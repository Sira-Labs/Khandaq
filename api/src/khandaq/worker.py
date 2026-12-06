"""Worker: executes queued container runs (spec 012, ADR-0015).

The API commits container runs as ``queued`` and sends ``NOTIFY khandaq_runs``. The worker:

1. at start and between runs, looks at runs left ``running`` longer than a live run can take
   and ends those that no worker holds and whose containers are gone (spec 032 §7);
1a. on every iteration, queues runs for due campaigns (spec 016, ADR-0017) and delivers due
    alerts on worsened campaign diffs (spec 017);
2. claims the oldest queued run (``FOR UPDATE SKIP LOCKED``), re-checks its scope, marks it
   ``running`` and commits — or records it ``rejected``;
3. executes it in a sandboxed container (``DockerRunner``) and records the outcome;
4. when the queue is empty, waits for a notification or the poll interval, whichever comes first,
   so a lost notification only delays a run.

One run at a time per worker process; scale by running more workers.
"""

from __future__ import annotations

import datetime as dt
import logging
import signal
import threading
import time
from collections.abc import Callable

from psycopg.errors import UndefinedTable
from sqlalchemy import Engine, create_engine
from sqlalchemy.exc import OperationalError, ProgrammingError, SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from . import deployment
from .adapters.docker import OVERHEAD_SECONDS
from .alerts import deliver_due
from .campaigns import schedule_due
from .runs import (
    NOTIFY_CHANNEL,
    START_BUDGET,
    claim_next_run,
    execute_run,
    recover_stale_runs,
)
from .settings import Settings, get_settings

log = logging.getLogger("khandaq.worker")

# Past the adapter timeout plus what the runner's own Docker calls may take around it
# (``OVERHEAD_SECONDS``) and the budget a run has to reach its start (``START_BUDGET``, enforced
# by a fence in ``execute_run``), a run that is still "running" is looked at by recovery. That
# is a threshold, not proof that its worker died: a live worker may hold it, or have left it
# `running` on purpose because its containers could not be removed. Recovery still asks for the
# worker's hold and for the Docker cleanup. The margin is for recording the results.
STALE_MARGIN = dt.timedelta(minutes=10)
HEARTBEAT_SECONDS = 30.0
# Lost runs are looked for at start and then this often: a run kept `running` because its
# containers could not be removed (spec 032) is retried without a worker restart.
RECOVERY_SECONDS = 300.0


class Notifications:
    """A dedicated autocommit connection LISTENing on the run channel."""

    def __init__(self, engine: Engine) -> None:
        raw = engine.raw_connection()
        conn = raw.driver_connection
        if conn is None:  # pragma: no cover - a pooled connection always has its driver connection
            raise RuntimeError("no driver connection to LISTEN on")
        self._raw = raw
        self._conn = conn
        self._conn.autocommit = True
        self._conn.execute(f"LISTEN {NOTIFY_CHANNEL}")

    def wait(self, timeout: float) -> None:
        for _ in self._conn.notifies(timeout=timeout, stop_after=1):
            pass

    def close(self) -> None:
        self._raw.close()


def work_once(engine: Engine, runner=None) -> bool:
    """Claim and execute one run; ``True`` if there was a queued run to look at."""
    with Session(engine) as session:
        run_id = claim_next_run(session)
        if run_id is None:
            return False
        log.info("executing run %s", run_id)
        run = execute_run(session, run_id, runner=runner)
        log.info("run %s %s", run_id, run.state)
        return True


def schedule_campaigns(engine: Engine) -> int:
    """Queue runs for due campaigns (spec 016, ADR-0017); returns how many were due."""
    with Session(engine) as session:
        return schedule_due(session)


def deliver_alerts(engine: Engine) -> int:
    """Send due alerts on worsened campaign diffs (spec 017); returns how many were attempted."""
    with Session(engine) as session:
        return deliver_due(session)


def drain(engine: Engine, runner=None) -> int:
    """Execute queued runs until none is left; returns how many were looked at."""
    count = 0
    while work_once(engine, runner):
        count += 1
    return count


def stale_after(settings: Settings) -> dt.timedelta:
    """How long a run may be ``running`` before recovery looks at it. The age proves nothing by
    itself (a worker also leaves a run ``running`` when its containers could not be removed):
    recovery still checks the hold and the Docker cleanup. It covers every bounded step of a
    live run, so a run that a worker is still executing is not even looked at (spec 032)."""
    longest_run = settings.adapter_timeout_seconds + OVERHEAD_SECONDS
    return START_BUDGET + dt.timedelta(seconds=longest_run) + STALE_MARGIN


def _recover_lost_runs(engine: Engine, settings: Settings) -> None:
    with Session(engine) as session:
        older = stale_after(settings)
        if lost := recover_stale_runs(session, older_than=older):
            log.warning("failed %d run(s) a previous worker lost", lost)


def _schema_missing(exc: ProgrammingError) -> bool:
    """A table the worker needs does not exist yet: the API's boot migrations have not run."""
    return isinstance(exc.orig, UndefinedTable)


class Heartbeat:
    """Writes this worker's heartbeat at start and then at most every ``every`` seconds (spec
    023), and prunes week-old rows once."""

    def __init__(self, settings: Settings, every: float = HEARTBEAT_SECONDS) -> None:
        self.settings = settings
        self.every = every
        self.wid = deployment.worker_id()
        self.started_at = dt.datetime.now(dt.UTC)
        self._last: float | None = None
        self._pruned = False

    def maybe_beat(self, engine: Engine) -> bool:
        now = time.monotonic()
        if self._last is not None and now - self._last < self.every:
            return False
        self._last = now  # a failed beat is retried after the interval, not on every iteration
        try:
            with Session(engine) as session:
                if not self._pruned:
                    deployment.prune(session)
                    self._pruned = True
                deployment.beat(session, self.settings, wid=self.wid, started_at=self.started_at)
        except SQLAlchemyError as exc:  # telemetry must never stop the worker from running work
            log.warning("worker heartbeat not recorded: %s", type(exc).__name__)
            return False
        return True


def run_forever(
    settings: Settings,
    stop: threading.Event,
    engine_factory: Callable[[str], Engine] | None = None,
) -> None:
    make_engine = engine_factory or (lambda url: create_engine(url, pool_pre_ping=True))
    engine = make_engine(settings.database_url)
    listen_engine = create_engine(settings.database_url, poolclass=NullPool)
    notifications: Notifications | None = None
    recovered: float | None = None
    heartbeat = Heartbeat(settings)
    try:
        while not stop.is_set():
            try:
                # Inside the retry loop: a database still starting when the worker starts is
                # retried like any later outage instead of killing the process (PR #31 review).
                if recovered is None or time.monotonic() - recovered >= RECOVERY_SECONDS:
                    _recover_lost_runs(engine, settings)
                    recovered = time.monotonic()
                if notifications is None:
                    notifications = Notifications(listen_engine)
                heartbeat.maybe_beat(engine)
                schedule_campaigns(engine)
                deliver_alerts(engine)
                if work_once(engine):
                    continue
                notifications.wait(settings.worker_poll_seconds)
            except (OperationalError, ProgrammingError) as exc:
                # A database restarting, or one the API has not migrated yet (a worker can start
                # first on a fresh install): back off and retry. Any other programming error is a
                # bug and still ends the loop.
                if isinstance(exc, ProgrammingError) and not _schema_missing(exc):
                    raise
                log.error("database unavailable: %s", exc)
                if notifications is not None:
                    notifications.close()
                    notifications = None
                stop.wait(settings.worker_poll_seconds)
    finally:
        if notifications is not None:
            notifications.close()
        engine.dispose()
        listen_engine.dispose()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    settings = get_settings()
    settings.validate_runtime()
    log.info("khandaq-worker up (env=%s)", settings.env)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if not settings.database_url:
        log.error("KHANDAQ_DATABASE_URL is not set; the worker has nothing to do")
        stop.wait()
        return
    run_forever(settings, stop)
    log.info("khandaq-worker shutting down")


if __name__ == "__main__":
    main()
