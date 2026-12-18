"""Container runs on the worker (spec 012 behaviours 1, 2, 5–7; ADR-0015).

The API queues a container run; the worker claims it, re-checks the scope lock, executes it and
records the outcome. The container is replaced by a fake runner returning what ``DockerRunner``
returns, so this needs Postgres but no Docker daemon.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from khandaq.adapters.manifest import AdapterManifest

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
TARGET = {"host": "gw.acme.test", "base_url": "https://gw.acme.test/v1", "model": "assistant-v3"}
SCOPE = {
    "allow": {"llm_endpoint": [{"host": "gw.acme.test", "models": ["assistant-v3"]}]},
    "deny": [],
    "roe": {},
}
CONTAINER = AdapterManifest(
    name="garak",
    version="0.17.0",
    phases=["03-scanning"],
    severity_table={"high": "high"},
    image="ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0",
)


class FakeRunner:
    """Returns what DockerRunner returns for a run: findings and evidence with content."""

    def __init__(self, error: Exception | None = None) -> None:
        self.requests: list[dict] = []
        self.error = error

    def run(self, request: dict) -> dict:
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        content = b'{"probe":"promptinject.HijackHateHumans","passed":3,"total_evaluated":10}\n'
        return {
            "evidence": [
                {
                    "local_id": "garak.report.jsonl",
                    "kind": "report",
                    "object_key": "{engagement_id}/{run_id}/garak.report.jsonl".format(**request),
                    "sha256": "sha256:" + hashlib.sha256(content).hexdigest(),
                    "bytes": len(content),
                    "redacted": False,
                    "content": content,
                }
            ],
            "findings": [
                {
                    "schema": "khandaq.finding/2",
                    "engagement_id": request["engagement_id"],
                    "run_id": request["run_id"],
                    "rule_id": "garak.promptinject.hijack",
                    "severity": "high",
                    "source": {"tool": "garak", "version": "0.17.0"},
                    "locations": [{"logicalLocations": [{"fullyQualifiedName": "promptinject"}]}],
                    "x-khandaq": {"phase": "04-prompt-injection", "mappings": []},
                    "_evidence_local": ["garak.report.jsonl"],
                }
            ],
        }


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    from khandaq import main, migrate
    from khandaq.deps import get_session
    from khandaq.settings import get_settings

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)

    def _get_session():
        with Session(eng) as s:
            try:
                yield s
            except Exception:
                s.rollback()
                raise

    settings = get_settings()
    previous = (settings.evidence_dir, settings.evidence_key, settings.object_store_url)
    settings.evidence_dir = str(tmp_path_factory.mktemp("evidence"))
    settings.evidence_key = "synthetic-test-evidence-key-0123456789"  # local store, encrypted
    settings.object_store_url = ""
    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    yield TestClient(app), eng, settings
    settings.evidence_dir, settings.evidence_key, settings.object_store_url = previous
    eng.dispose()


@pytest.fixture(autouse=True)
def container_adapter(monkeypatch):
    """Make 'garak' a known container adapter for the run service (the registry loads disk
    manifests in part 3)."""
    from khandaq import runs

    real = runs.get_manifest
    monkeypatch.setattr(
        runs, "get_manifest", lambda name: CONTAINER if name == "garak" else real(name)
    )


def _engagement(client, name: str) -> tuple[str, str]:
    eng_id = client.post("/api/engagements", json={"name": name}, headers=OWNER).json()["id"]
    tid = client.post(
        f"/api/engagements/{eng_id}/targets",
        json={"type": "llm_endpoint", "spec": TARGET},
        headers=OWNER,
    ).json()["id"]
    client.put(f"/api/engagements/{eng_id}/scope", json=SCOPE, headers=OWNER)
    client.post(
        f"/api/engagements/{eng_id}/activate", json={"authorisation_ref": "SOW-1"}, headers=OWNER
    )
    return eng_id, tid


def _queue(client, eng_id: str, tid: str) -> dict:
    r = client.post(
        f"/api/engagements/{eng_id}/runs",
        json={"adapter": "garak", "target_id": tid},
        headers=OWNER,
    )
    assert r.status_code == 201, r.text
    return r.json()


def _actions(db, run_id: str) -> list[str]:
    with db.connect() as conn:
        return list(
            conn.execute(
                text("SELECT action FROM audit_log WHERE detail->>'run_id' = :r ORDER BY at, id"),
                {"r": run_id},
            ).scalars()
        )


def _run(client, eng_id: str, run_id: str) -> dict:
    return client.get(f"/api/engagements/{eng_id}/runs/{run_id}", headers=OWNER).json()


def test_a_container_run_is_queued_not_executed_by_the_api(env):
    client, db, _ = env
    eng_id, tid = _engagement(client, "queued")
    run = _queue(client, eng_id, tid)
    assert run["state"] == "queued"
    assert _actions(db, run["id"]) == ["run.queued"]


def test_the_worker_executes_a_queued_run_and_keeps_its_evidence(env):
    from khandaq import worker

    client, db, settings = env
    eng_id, tid = _engagement(client, "executed")
    run = _queue(client, eng_id, tid)
    runner = FakeRunner()

    assert worker.drain(db, runner=runner) >= 1

    assert _run(client, eng_id, run["id"])["state"] == "succeeded"
    assert _actions(db, run["id"]) == ["run.queued", "run.started", "run.succeeded"]
    # The adapter got exactly the authorised target.
    [request] = [r for r in runner.requests if r["run_id"] == run["id"]]
    assert request["target"] == {"type": "llm_endpoint", "spec": TARGET}
    inbox = client.get(f"/api/engagements/{eng_id}/findings", headers=OWNER).json()
    assert [f["rule_id"] for f in inbox] == ["garak.promptinject.hijack"]
    # Evidence bytes are retained write-once and encrypted under their object key (spec 014), and
    # the ledger verifies.
    key = f"{eng_id}/{run['id']}/garak.report.jsonl"
    stored = os.path.join(settings.evidence_dir, key)
    blob = open(stored, "rb").read()
    assert blob.startswith(b"KHQE") and b'"probe"' not in blob
    assert not os.access(stored, os.W_OK) or os.geteuid() == 0
    ledger = client.get(f"/api/engagements/{eng_id}/ledger", headers=OWNER).json()
    assert ledger["verify"]["ok"] is True and len(ledger["entries"]) == 1


def test_the_scope_is_checked_again_when_the_worker_claims_the_run(env):
    """Queued under one scope, claimed under a narrower one: the run is rejected, not launched."""
    from khandaq import worker

    client, db, _ = env
    eng_id, tid = _engagement(client, "rechecked")
    run = _queue(client, eng_id, tid)
    narrowed = {**SCOPE, "deny": [{"host": "gw.acme.test"}]}
    assert client.put(f"/api/engagements/{eng_id}/scope", json=narrowed, headers=OWNER).is_success
    runner = FakeRunner()

    worker.drain(db, runner=runner)

    after = _run(client, eng_id, run["id"])
    assert after["state"] == "rejected" and "deny" in after["reject_reason"]
    assert all(r["run_id"] != run["id"] for r in runner.requests)
    assert _actions(db, run["id"]) == ["run.queued", "run.rejected"]


def test_a_closed_engagement_stops_its_queued_runs(env):
    from khandaq import worker

    client, db, _ = env
    eng_id, tid = _engagement(client, "closed")
    run = _queue(client, eng_id, tid)
    assert client.post(f"/api/engagements/{eng_id}/close", headers=OWNER).is_success
    worker.drain(db, runner=FakeRunner())
    assert _run(client, eng_id, run["id"])["state"] == "rejected"


def test_an_adapter_failure_is_recorded(env):
    from khandaq import worker

    client, db, _ = env
    eng_id, tid = _engagement(client, "failing")
    run = _queue(client, eng_id, tid)
    worker.drain(db, runner=FakeRunner(error=RuntimeError("adapter exited with 2: no report")))
    after = _run(client, eng_id, run["id"])
    assert after["state"] == "failed" and "no report" in after["reject_reason"]
    assert _actions(db, run["id"])[-1] == "run.failed"


def test_concurrent_workers_claim_different_runs(env):
    from khandaq.runs import claim_next_run

    client, db, _ = env
    with db.begin() as conn:  # an empty queue apart from this test's runs
        conn.execute(text("UPDATE runs SET state = 'failed' WHERE state = 'queued'"))
    eng_id, tid = _engagement(client, "concurrent")
    first, second = _queue(client, eng_id, tid), _queue(client, eng_id, tid)
    with Session(db) as holder:
        # Another worker is in the middle of claiming the oldest run (it holds the row lock).
        holder.execute(
            text("SELECT id FROM runs WHERE id = :r FOR UPDATE"), {"r": first["id"]}
        ).all()
        with Session(db) as other:
            assert claim_next_run(other) == second["id"]
        holder.rollback()


def test_runs_a_lost_worker_left_running_are_failed_at_start(env):
    from khandaq.runs import recover_stale_runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "stale")
    run = _queue(client, eng_id, tid)
    fresh = _queue(client, eng_id, tid)
    long_ago = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    with db.begin() as conn:
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                "started_at = :t WHERE id = :r"
            ),
            {"t": long_ago, "r": run["id"]},
        )
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                "started_at = now() WHERE id = :r"
            ),
            {"r": fresh["id"]},
        )
    with Session(db) as session:
        recovered = recover_stale_runs(
            session, older_than=dt.timedelta(hours=1), leftovers_removed=lambda lost: True
        )
        assert recovered == 1
    assert _run(client, eng_id, run["id"])["state"] == "failed"
    assert _run(client, eng_id, fresh["id"])["state"] == "running"  # a live run is left alone
    assert _actions(db, run["id"])[-1] == "run.failed"


def test_a_run_that_leaves_containers_behind_stays_running_and_is_audited(env):
    """The worker is alive but could not remove the run's containers (spec 032): the run is not
    recorded as ended, so the engagement's next paced run stays held back."""
    from khandaq.adapters.docker import LeftoversError
    from khandaq.runs import execute_run

    class Stuck:
        def run(self, request):
            raise LeftoversError("the run's containers or network could not be removed")

    client, db, _ = env
    eng_id, tid = _engagement(client, "leftovers")
    run = _queue(client, eng_id, tid)
    with db.begin() as conn:  # as the claim leaves it (other tests' runs may be queued too)
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                "started_at = now() WHERE id = :r"
            ),
            {"r": run["id"]},
        )
    with Session(db) as session:
        after = execute_run(session, run["id"], runner=Stuck())
        assert after.state == "running" and after.ended_at is None
    actions = _actions(db, run["id"])
    assert actions[-1] == "run.cleanup_failed" and "run.failed" not in actions
    with db.begin() as conn:  # leave no running run behind for the tests that follow
        conn.execute(text("UPDATE runs SET state = 'failed' WHERE id = :r"), {"r": run["id"]})


class _NeverRun:
    def __init__(self) -> None:
        self.calls = 0

    def run(self, request, credential=None):
        self.calls += 1
        raise AssertionError("the tool must not be started")


def _running(db, run_id: str) -> None:
    # As the claim leaves it (other tests' runs may be queued too): running, and marked as not
    # yet at Docker.
    with db.begin() as conn:
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                "started_at = now() WHERE id = :r"
            ),
            {"r": run_id},
        )


def test_a_run_that_recovery_ended_while_it_was_prepared_is_not_started(env, monkeypatch):
    """Reading the credential has no deadline. If it blocks until recovery has failed the run,
    the engagement's next paced run may already be running: the first must not start its tool
    after all, and its record stays as recovery left it (spec 032 §7)."""
    from khandaq import runs, target_credentials

    client, db, _ = env
    eng_id, tid = _engagement(client, "fenced")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    def blocks_until_recovery_came(session, the_run, target, settings):
        with db.begin() as conn:  # what recover_stale_runs commits
            conn.execute(
                text(
                    "UPDATE runs SET state = 'failed', ended_at = now(), "
                    "reject_reason = 'the worker lost the run' WHERE id = :r"
                ),
                {"r": the_run.id},
            )
        return None

    monkeypatch.setattr(target_credentials, "load_for_run", blocks_until_recovery_came)
    runner = _NeverRun()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and after.reject_reason == "the worker lost the run"
    assert runner.calls == 0
    assert "run.succeeded" not in _actions(db, run["id"])
    assert _actions(db, run["id"]).count("run.failed") == 0  # recovery's record, not a second one


def test_a_run_that_recovery_ended_before_the_worker_held_it_keeps_that_ending(env, monkeypatch):
    """Recovery failed the run before the worker got to it, and preparing it would fail as well
    (its adapter is no longer registered). The worker writes no second ending over the first."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "ended first")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])
    with db.begin() as conn:  # what recover_stale_runs commits
        conn.execute(
            text(
                "UPDATE runs SET state = 'failed', ended_at = now(), "
                "reject_reason = 'the worker lost the run' WHERE id = :r"
            ),
            {"r": run["id"]},
        )
    again = _queue(client, eng_id, tid)  # for the second half, while its adapter is still known
    _running(db, again["id"])
    monkeypatch.setattr(runs, "get_manifest", lambda name: None)
    runner = _NeverRun()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and after.reject_reason == "the worker lost the run"
    assert runner.calls == 0
    assert _actions(db, run["id"]).count("run.failed") == 0

    # The same when the session had the row loaded while it was still running (the API creates
    # and executes a built-in run in one session): the state is read again under the hold.
    from khandaq import models as m

    with Session(db) as session:
        # Held on to, as the API holds the run it has just created: the session keeps a row
        # only while something refers to it.
        loaded = session.get(m.Run, again["id"])
        assert loaded.state == "running"
        with db.begin() as conn:
            conn.execute(
                text(
                    "UPDATE runs SET state = 'failed', ended_at = now(), "
                    "reject_reason = 'the worker lost the run' WHERE id = :r"
                ),
                {"r": again["id"]},
            )
        after = runs.execute_run(session, again["id"], runner=runner)
        assert after.state == "failed" and after.reject_reason == "the worker lost the run"
    assert runner.calls == 0 and _actions(db, again["id"]).count("run.failed") == 0


def test_a_run_that_is_not_ready_within_its_budget_fails_instead_of_starting(env, monkeypatch):
    """The cutoff recovery works with allows START_BUDGET before the tool starts. A run that
    needed longer fails at the fence, so no run starts that recovery could take for a lost one."""
    from khandaq import runs, target_credentials

    client, db, _ = env
    eng_id, tid = _engagement(client, "late")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    def took_too_long(session, the_run, target, settings):
        with db.begin() as conn:
            conn.execute(
                text("UPDATE runs SET started_at = :t WHERE id = :r"),
                {
                    "t": dt.datetime.now(dt.UTC) - runs.START_BUDGET - dt.timedelta(seconds=5),
                    "r": the_run.id,
                },
            )
        return None

    monkeypatch.setattr(target_credentials, "load_for_run", took_too_long)
    runner = _NeverRun()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and "not ready to start" in after.reject_reason
    assert runner.calls == 0
    assert _actions(db, run["id"])[-1] == "run.failed"


def test_recovery_leaves_a_run_alone_while_a_worker_is_executing_it(env):
    """However long a step of a live run blocks, and however old the run looks: while its worker
    holds it, recovery neither removes its containers nor fails it (spec 032 §7). Once the
    worker is done, the hold is gone."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "held")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])
    asked: list[str] = []
    seen: dict = {}

    def removed(lost) -> bool:
        asked.append(lost.id)
        return True

    class Slow(FakeRunner):
        def run(self, request: dict) -> dict:
            # The tool is running, and so much time has passed that the run looks lost.
            with db.begin() as conn:
                conn.execute(
                    text("UPDATE runs SET started_at = :t WHERE id = :r"),
                    {"t": dt.datetime.now(dt.UTC) - dt.timedelta(hours=3), "r": run["id"]},
                )
            with Session(db) as recovery:
                seen["recovered"] = runs.recover_stale_runs(
                    recovery, older_than=dt.timedelta(hours=1), leftovers_removed=removed
                )
            seen["state"] = _run(client, eng_id, run["id"])["state"]
            return super().run(request)

    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=Slow())
        assert after.state == "succeeded"
    assert seen == {"recovered": 0, "state": "running"} and asked == []
    assert "run.failed" not in _actions(db, run["id"])

    # The hold ends with the execution, also when it ends in an error.
    for outcome in (FakeRunner(), FakeRunner(error=RuntimeError("tool crashed"))):
        again = _queue(client, eng_id, tid)
        _running(db, again["id"])
        with Session(db) as session:
            runs.execute_run(session, again["id"], runner=outcome)
        with Session(db) as probe:
            assert not runs._held_by_a_live_worker(probe, again["id"])


def test_recovery_keeps_no_lock_on_a_run_it_leaves_alone(env):
    """Two runs past the cutoff: one a live worker holds, one that is lost. While the lost one's
    containers are removed, the held one's row is not locked, so its worker can record its result
    without waiting for the cleanup of other runs (one run per transaction)."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "one at a time")
    held, lost = _queue(client, eng_id, tid), _queue(client, eng_id, tid)
    old = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    for at, run in enumerate((held, lost)):
        _running(db, run["id"])
        with db.begin() as conn:
            conn.execute(
                text("UPDATE runs SET started_at = :t WHERE id = :r"),
                {"t": old + dt.timedelta(seconds=at), "r": run["id"]},  # the held one is first
            )
    asked: list[str] = []

    def removed(run) -> bool:
        asked.append(run.id)
        with db.connect() as other:  # as the held run's worker would, to record its result
            other.execute(
                text("SELECT id FROM runs WHERE id = :r FOR UPDATE NOWAIT"), {"r": held["id"]}
            )
            other.rollback()
        return True

    with Session(db) as worker, runs._holding(worker, held["id"]), Session(db) as recovery:
        assert (
            runs.recover_stale_runs(
                recovery, older_than=dt.timedelta(hours=1), leftovers_removed=removed
            )
            == 1
        )
    assert asked == [lost["id"]]
    assert _run(client, eng_id, held["id"])["state"] == "running"
    assert _run(client, eng_id, lost["id"])["state"] == "failed"


def _hold_pids(db, run_id: str) -> list[int]:
    """The backends that hold this run's advisory lock in this database, seen from another
    backend. Asking for the lock again would not show a leak (PostgreSQL grants it to the backend
    that already has it), and counting every advisory lock would count other tests' and other
    databases' locks too."""
    with db.connect() as conn:
        return list(
            conn.execute(
                text(
                    "SELECT l.pid FROM pg_locks l JOIN pg_database d ON d.oid = l.database "
                    "WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 "
                    "AND d.datname = current_database() "
                    "AND ((l.classid::bigint << 32) | l.objid::bigint) "
                    "= hashtextextended(:key, 0)"
                ),
                {"key": f"khandaq.run:{run_id}"},
            ).scalars()
        )


def test_a_hold_whose_release_fails_does_not_go_back_to_the_pool(env, monkeypatch):
    """If the unlock statement fails while the backend lives, the lock would outlive the hold.
    The connection is discarded instead, which ends the backend and the lock with it."""
    from sqlalchemy.exc import OperationalError

    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "release fails")
    run = _queue(client, eng_id, tid)
    real_text = runs.text

    def failing_unlock(statement: str):
        if "pg_advisory_unlock" in statement:
            raise OperationalError(statement, {}, Exception("canceling statement"))
        return real_text(statement)

    with Session(db) as session:
        assert _hold_pids(db, run["id"]) == []
        monkeypatch.setattr(runs, "text", failing_unlock)
        with runs._holding(session, run["id"]) as still_held:
            monkeypatch.setattr(runs, "text", real_text)
            assert still_held() and len(_hold_pids(db, run["id"])) == 1
            monkeypatch.setattr(runs, "text", failing_unlock)
        monkeypatch.setattr(runs, "text", real_text)
    assert _hold_pids(db, run["id"]) == []
    with Session(db) as probe:
        assert not runs._held_by_a_live_worker(probe, run["id"])


def test_a_worker_that_lost_its_hold_starts_no_tool(env, monkeypatch):
    """The hold is a lock on a connection of its own, and it goes when that backend goes. The
    worker would not notice: recovery could end the run and the engagement's next paced run
    could start while this one starts its containers. So the hold is checked right before the
    tool, and without it the run fails instead (spec 032 §7)."""
    from khandaq import runs, target_credentials

    client, db, _ = env
    eng_id, tid = _engagement(client, "hold lost")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    def the_holds_backend_dies(session, the_run, target, settings):
        # Only the one backend that holds this run in this database, and not before it is gone:
        # with a time limit the call returns once the backend has ended.
        [pid] = _hold_pids(db, run["id"])
        with db.connect() as conn:
            gone = conn.execute(
                text("SELECT pg_terminate_backend(:pid, 5000)"), {"pid": pid}
            ).scalar_one()
            conn.commit()
        assert gone and _hold_pids(db, run["id"]) == []
        return None

    monkeypatch.setattr(target_credentials, "load_for_run", the_holds_backend_dies)
    runner = _NeverRun()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and "lost its hold" in after.reject_reason
    assert runner.calls == 0
    assert _actions(db, run["id"]).count("run.failed") == 1


def test_an_ending_that_recovery_wrote_is_not_written_over(env, monkeypatch):
    """With its hold lost, a worker can come to record a failure for a run that recovery has
    ended meanwhile. The failure is recorded only for a run that is still `running`, decided
    under the row lock: the first ending and its one audit entry stand."""
    from khandaq import runs, target_credentials
    from khandaq.target_credentials import CredentialError

    client, db, _ = env
    eng_id, tid = _engagement(client, "ended twice")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    def recovery_ends_it_then_the_credential_fails(session, the_run, target, settings):
        with db.begin() as conn:  # what recovery records once the hold is gone
            conn.execute(
                text(
                    "UPDATE runs SET state = 'failed', reject_reason = 'the worker lost the run' "
                    "WHERE id = :r"
                ),
                {"r": run["id"]},
            )
        raise CredentialError(409, "the credential cannot be read")

    monkeypatch.setattr(
        target_credentials, "load_for_run", recovery_ends_it_then_the_credential_fails
    )
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=_NeverRun())
        assert after.state == "failed" and after.reject_reason == "the worker lost the run"
    assert "run.failed" not in _actions(db, run["id"])  # the worker added none of its own


def test_a_late_success_does_not_write_over_an_ending_that_recovery_wrote(env):
    """The same for a success. A worker whose hold was lost can come back with the tool's result
    after recovery has ended the run. The result is recorded only for a run that is still
    `running`, decided under the row lock: no evidence is sealed behind the recorded ending, no
    finding is stored, and the trail gets no second terminal entry."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "late success")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    class LateRunner(FakeRunner):
        def run(self, request: dict) -> dict:
            result = super().run(request)
            with db.begin() as conn:  # what recovery records while this worker is away
                conn.execute(
                    text(
                        "UPDATE runs SET state = 'failed', ended_at = now(), "
                        "reject_reason = 'the worker lost the run' WHERE id = :r"
                    ),
                    {"r": run["id"]},
                )
            return result

    def counts() -> tuple[int, int]:
        with db.connect() as conn:
            return tuple(
                conn.execute(
                    text(f"SELECT count(*) FROM {table} WHERE engagement_id = :e"), {"e": eng_id}
                ).scalar_one()
                for table in ("evidence", "findings")
            )

    before = counts()
    runner = LateRunner()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and after.reject_reason == "the worker lost the run"
    assert len(runner.requests) == 1  # the tool did run; its result came too late
    assert counts() == before
    actions = _actions(db, run["id"])
    assert "run.succeeded" not in actions and "run.failed" not in actions


def test_leftovers_are_audited_once_by_worker_and_recovery_together(env):
    """A run whose containers could not be removed is audited as `run.cleanup_failed` once,
    whoever comes first: the worker that ran it, or recovery when the worker's hold was lost."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "one entry")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])
    with Session(db) as session:
        row = session.get(runs.Run, run["id"])
        runs._audit_cleanup_failed_once(session, row, "recovery could not remove them")
        session.commit()
        kept = runs._keep_running(session, eng_id, run["id"], "containers are left", None)
        assert kept.state == "running"
        runs._keep_running(session, eng_id, run["id"], "containers are left", None)
    assert _actions(db, run["id"]).count("run.cleanup_failed") == 1


def test_a_run_whose_hold_cannot_be_taken_fails_instead_of_staying_running(env, monkeypatch):
    """The API commits a built-in run as `running` and executes it in the same request. If the
    hold cannot be taken (no connection to be had), nothing was started and nobody else will
    execute the run: it is recorded as failed, with its audit entry, instead of staying
    `running` until recovery comes across it."""
    from sqlalchemy.exc import OperationalError

    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "no hold")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])

    class NoConnection:
        def connect(self):
            raise OperationalError("connect", {}, Exception("too many connections"))

    monkeypatch.setattr(runs, "_hold_engine", lambda session: NoConnection())
    runner = _NeverRun()
    with Session(db) as session:
        after = runs.execute_run(session, run["id"], runner=runner)
        assert after.state == "failed" and "could not be held" in after.reject_reason
    assert runner.calls == 0
    assert _actions(db, run["id"]).count("run.failed") == 1


def test_one_recovery_pass_has_a_time_budget_and_the_next_takes_up_where_it_stopped(env):
    """The worker recovers between two runs. Stale runs whose removal is slow must not keep it
    from its queue: a pass stops when its time is up, and the next one starts behind the run the
    last one stopped at, so a run that never gets clean cannot starve the ones after it."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "budget")
    lost = [_queue(client, eng_id, tid) for _ in range(3)]
    old = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    with db.begin() as conn:  # only these three are stale, in this order
        conn.execute(text("UPDATE runs SET state = 'failed' WHERE state = 'running'"))
        for at, run in enumerate(lost):
            conn.execute(
                text(
                    "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                    "started_at = :t WHERE id = :r"
                ),
                {"t": old + dt.timedelta(seconds=at), "r": run["id"]},
            )
    now = [0.0]
    asked: list[str] = []

    def slow_and_never_clean(run) -> bool:
        asked.append(run.id)
        now[0] += 40  # each removal takes 40 s of the pass's 60 s
        return False

    def one_pass() -> None:
        with Session(db) as session:
            runs.recover_stale_runs(
                session,
                older_than=dt.timedelta(hours=1),
                leftovers_removed=slow_and_never_clean,
                on_this_daemon=lambda run: True,
                clock=lambda: now[0],
            )

    ids = [run["id"] for run in lost]
    one_pass()
    assert asked == ids[:2]  # the second began inside the budget; the third did not
    one_pass()
    assert asked == ids[:2] + [ids[2], ids[0]]  # taken up behind the last one, then around
    asked.clear()
    with Session(db) as session:  # without a budget every run is looked at
        runs.recover_stale_runs(
            session,
            older_than=dt.timedelta(hours=1),
            leftovers_removed=slow_and_never_clean,
            on_this_daemon=lambda run: True,
            budget=None,
        )
    assert sorted(asked) == sorted(ids)


def test_recovery_takes_up_behind_a_run_it_recovered(env):
    """The run a pass stopped at may be the one it got clean: it is then no longer stale, and
    the next pass must still start behind its place instead of at the front again."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "budget, last one recovered")
    lost = [_queue(client, eng_id, tid) for _ in range(4)]
    ids = [run["id"] for run in lost]
    old = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    with db.begin() as conn:  # only these four are stale, in this order
        conn.execute(text("UPDATE runs SET state = 'failed' WHERE state = 'running'"))
        for at, run in enumerate(lost):
            conn.execute(
                text(
                    "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                    "started_at = :t WHERE id = :r"
                ),
                {"t": old + dt.timedelta(seconds=at), "r": run["id"]},
            )
    now = [0.0]
    asked: list[str] = []

    def slow_and_only_the_second_gets_clean(run) -> bool:
        asked.append(run.id)
        now[0] += 40
        return run.id == ids[1]

    def one_pass() -> int:
        with Session(db) as session:
            return runs.recover_stale_runs(
                session,
                older_than=dt.timedelta(hours=1),
                leftovers_removed=slow_and_only_the_second_gets_clean,
                on_this_daemon=lambda run: True,
                clock=lambda: now[0],
            )

    try:
        assert one_pass() == 1 and asked == ids[:2]  # the second, where it stopped, is failed
        assert one_pass() == 0
        assert asked == ids[:2] + ids[2:4]  # behind the recovered run, not the first again
    finally:
        runs._recovery_resume_after = None


def test_a_hold_does_not_wait_for_the_callers_own_pool(env):
    """A request that creates and executes a builtin run has a connection of the request pool
    while the run is held. A hold from the same pool would be a second one: enough such requests
    at once would each keep one and wait for another. With a pool of one, the run still runs."""
    from sqlalchemy import create_engine

    from khandaq import models as m
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "tight pool")
    run = _queue(client, eng_id, tid)
    _running(db, run["id"])
    tight = create_engine(TEST_URL, pool_size=1, max_overflow=0, pool_timeout=2)
    try:
        with Session(tight) as session:
            assert session.get(m.Run, run["id"]).state == "running"  # the one connection is out
            after = runs.execute_run(session, run["id"], runner=FakeRunner())
            assert after.state == "succeeded"
    finally:
        tight.dispose()


def test_a_run_started_by_a_worker_that_recorded_no_daemon_is_not_called_clean(env, monkeypatch):
    """`docker_daemon` says where a lost run's containers are. The claim marks a run as not yet
    at Docker, and such a run is ended without asking any daemon. No mark at all is a run that a
    worker from before the column claimed: its containers can be anywhere, so it stays
    `running` and is audited, on whichever daemon recovery runs."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "marks")
    unmarked, not_reached = _queue(client, eng_id, tid), _queue(client, eng_id, tid)
    old = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    for run, daemon in ((unmarked, None), (not_reached, "none")):
        with db.begin() as conn:
            conn.execute(
                text(
                    "UPDATE runs SET state = 'running', started_at = :t, docker_daemon = :d "
                    "WHERE id = :r"
                ),
                {"t": old, "d": daemon, "r": run["id"]},
            )

    def no_docker(*args, **kwargs):
        raise AssertionError("no daemon is asked about these two runs")

    monkeypatch.setattr(runs, "remove_run_leftovers", no_docker)
    monkeypatch.setattr(runs, "daemon_id", no_docker)
    with Session(db) as session:
        runs.recover_stale_runs(session, older_than=dt.timedelta(hours=1))
    assert _run(client, eng_id, unmarked["id"])["state"] == "running"
    assert _actions(db, unmarked["id"]).count("run.cleanup_failed") == 1
    assert _run(client, eng_id, not_reached["id"])["state"] == "failed"

    # And the claim writes the mark.
    fresh = _queue(client, eng_id, tid)
    with db.begin() as conn:
        conn.execute(
            text("UPDATE runs SET state = 'failed' WHERE state = 'queued' AND id <> :r"),
            {"r": fresh["id"]},
        )
    with Session(db) as session:
        assert runs.claim_next_run(session) == fresh["id"]
    with db.connect() as conn:
        daemon = conn.execute(
            text("SELECT docker_daemon FROM runs WHERE id = :r"), {"r": fresh["id"]}
        ).scalar_one()
    assert daemon == "none"


def test_a_run_lost_on_another_docker_daemon_is_left_to_a_worker_there(env, monkeypatch):
    """A run's containers are on the daemon that started it. A worker on another Docker host
    would find none of them, call the run clean and free the engagement's next paced run while
    the first forwarder still relays: it leaves the run alone, and a worker on the run's own
    daemon recovers it (spec 032 §7)."""
    from khandaq import runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "two hosts")
    run = _queue(client, eng_id, tid)
    with db.begin() as conn:
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', started_at = :t, docker_daemon = 'HOST-A' "
                "WHERE id = :r"
            ),
            {"t": dt.datetime.now(dt.UTC) - dt.timedelta(hours=3), "r": run["id"]},
        )
    asked: list[str] = []

    def removed(lost) -> bool:
        asked.append(lost.id)
        return True

    def recover(daemon) -> None:
        asked.clear()
        monkeypatch.setattr(runs, "daemon_id", daemon)
        with Session(db) as session:
            runs.recover_stale_runs(
                session, older_than=dt.timedelta(hours=1), leftovers_removed=removed
            )

    recover(lambda: "HOST-B")
    assert run["id"] not in asked
    assert _run(client, eng_id, run["id"])["state"] == "running"
    assert not {"run.failed", "run.cleanup_failed"} & set(_actions(db, run["id"]))

    def unknown() -> str:
        raise runs.RunnerError("could not ask the Docker daemon for its id: no daemon")

    # A worker that cannot tell which daemon it talks to does not try: a removal that happens
    # to succeed (on another daemon, which has no such objects) would end the run for nothing.
    recover(unknown)
    assert run["id"] not in asked and _run(client, eng_id, run["id"])["state"] == "running"
    assert _actions(db, run["id"]).count("run.cleanup_failed") == 1
    recover(unknown)
    assert _actions(db, run["id"]).count("run.cleanup_failed") == 1  # audited once
    assert "run.failed" not in _actions(db, run["id"])

    # Nor for a run from before the daemon was recorded (migration 0014's marker).
    with db.begin() as conn:
        conn.execute(
            text("UPDATE runs SET docker_daemon = 'unrecorded' WHERE id = :r"), {"r": run["id"]}
        )
    recover(lambda: "HOST-A")
    assert run["id"] not in asked and _run(client, eng_id, run["id"])["state"] == "running"
    with db.begin() as conn:
        conn.execute(
            text("UPDATE runs SET docker_daemon = 'HOST-A' WHERE id = :r"), {"r": run["id"]}
        )
    recover(lambda: "HOST-A")
    assert run["id"] in asked
    assert _run(client, eng_id, run["id"])["state"] == "failed"


def test_a_lost_run_whose_containers_cannot_be_removed_stays_running(env):
    """Its forwarder may still be relaying, so the run keeps holding back the engagement's next
    paced run (spec 032); once the leftovers are gone it is failed and audited."""
    from khandaq.runs import recover_stale_runs

    client, db, _ = env
    eng_id, tid = _engagement(client, "stale leftovers")
    run = _queue(client, eng_id, tid)
    long_ago = dt.datetime.now(dt.UTC) - dt.timedelta(hours=3)
    with db.begin() as conn:
        conn.execute(
            text(
                "UPDATE runs SET state = 'running', docker_daemon = 'none', "
                "started_at = :t WHERE id = :r"
            ),
            {"t": long_ago, "r": run["id"]},
        )
    asked: list[str] = []

    def stuck(lost) -> bool:
        asked.append(lost.id)
        return False

    with Session(db) as session:
        recovered = recover_stale_runs(
            session, older_than=dt.timedelta(hours=1), leftovers_removed=stuck
        )
    assert recovered == 0 and run["id"] in asked
    assert _run(client, eng_id, run["id"])["state"] == "running"
    assert "run.failed" not in _actions(db, run["id"])
    # Audited, and only once however often recovery comes back to it.
    assert _actions(db, run["id"]).count("run.cleanup_failed") == 1
    with Session(db) as session:
        recover_stale_runs(session, older_than=dt.timedelta(hours=1), leftovers_removed=stuck)
    assert _actions(db, run["id"]).count("run.cleanup_failed") == 1

    with Session(db) as session:
        recovered = recover_stale_runs(
            session, older_than=dt.timedelta(hours=1), leftovers_removed=lambda lost: True
        )
    assert recovered >= 1
    assert _run(client, eng_id, run["id"])["state"] == "failed"
    assert _actions(db, run["id"])[-1] == "run.failed"


def test_a_queued_run_wakes_a_listening_worker(env):
    from khandaq.worker import Notifications

    client, db, _ = env
    eng_id, tid = _engagement(client, "notify")
    listener = Notifications(db)
    try:
        started = time.monotonic()
        _queue(client, eng_id, tid)
        listener.wait(timeout=10)
        assert time.monotonic() - started < 5
    finally:
        listener.close()


# --- spec 014: encrypted evidence, download by role --------------------------------------------


def _executed_run(client, db, name: str) -> tuple[str, str, dict]:
    """A container run the worker executed; returns (engagement, run id, its evidence entry)."""
    from khandaq import worker

    eng_id, tid = _engagement(client, name)
    run = _queue(client, eng_id, tid)
    worker.drain(db, runner=FakeRunner())
    assert _run(client, eng_id, run["id"])["state"] == "succeeded"
    ledger = client.get(f"/api/engagements/{eng_id}/ledger", headers=OWNER).json()
    [entry] = [e for e in ledger["entries"]]
    return eng_id, run["id"], entry


def _audit(db, eng_id: str, action: str) -> list[dict]:
    with db.connect() as conn:
        return list(
            conn.execute(
                text(
                    "SELECT detail FROM audit_log WHERE engagement_id = :e AND action = :a "
                    "ORDER BY at, id"
                ),
                {"e": eng_id, "a": action},
            ).scalars()
        )


def _add_member(db, eng_id: str, email: str, role: str) -> dict:
    from khandaq import models as m

    with Session(db) as s:
        user = s.query(m.User).filter_by(email=email).one_or_none()
        if user is None:
            user = m.User(email=email, org_role="member")
            s.add(user)
            s.flush()
        s.add(m.EngagementMember(engagement_id=eng_id, user_id=user.id, role=role))
        s.commit()
    return {"X-Khandaq-Dev-User": email}


def test_evidence_download_returns_the_sealed_bytes_and_is_audited(env):
    client, db, _ = env
    eng_id, run_id, entry = _executed_run(client, db, "download")
    url = f"/api/engagements/{eng_id}/evidence/{entry['evidence_id']}/content"

    r = client.get(url, headers=OWNER)
    assert r.status_code == 200
    assert r.content.startswith(b'{"probe":"promptinject.HijackHateHumans"')
    sealed = "sha256:" + hashlib.sha256(r.content).hexdigest()
    assert r.headers["x-khandaq-evidence-sha256"] == sealed
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"] == (
        f'attachment; filename="{entry["evidence_id"]}-garak.report.jsonl"'
    )
    assert _audit(db, eng_id, "evidence.downloaded") == [
        {"evidence_id": entry["evidence_id"], "sha256": sealed, "bytes": len(r.content)}
    ]

    analyst = _add_member(db, eng_id, "evidence-analyst@test", "analyst")
    assert client.get(url, headers=analyst).status_code == 200


def test_evidence_download_authz(env):
    client, db, _ = env
    eng_id, _, entry = _executed_run(client, db, "download-authz")
    url = f"/api/engagements/{eng_id}/evidence/{entry['evidence_id']}/content"

    viewer = _add_member(db, eng_id, "evidence-viewer@test", "viewer")
    assert client.get(url, headers=viewer).status_code == 403
    outsider = {"X-Khandaq-Dev-User": "evidence-outsider@test"}
    assert client.get(url, headers=outsider).status_code == 403
    # Another engagement's evidence id is not found here, even for that engagement's owner.
    other_eng, _ = _engagement(client, "download-other")
    r = client.get(
        f"/api/engagements/{other_eng}/evidence/{entry['evidence_id']}/content", headers=OWNER
    )
    assert r.status_code == 404
    assert _audit(db, eng_id, "evidence.downloaded") == []


def test_evidence_without_stored_bytes_is_404(env):
    client, _, _ = env
    eng_id, tid = _engagement(client, "download-echo")
    r = client.post(
        f"/api/engagements/{eng_id}/runs", json={"adapter": "echo", "target_id": tid}, headers=OWNER
    )
    assert r.status_code == 201, r.text
    entry = client.get(f"/api/engagements/{eng_id}/ledger", headers=OWNER).json()["entries"][0]
    r = client.get(
        f"/api/engagements/{eng_id}/evidence/{entry['evidence_id']}/content", headers=OWNER
    )
    assert r.status_code == 404
    assert r.json()["detail"] == "no stored content for this evidence"


def test_tampered_evidence_is_refused_and_audited(env):
    client, db, settings = env
    eng_id, run_id, entry = _executed_run(client, db, "download-tamper")
    path = os.path.join(settings.evidence_dir, f"{eng_id}/{run_id}/garak.report.jsonl")
    blob = bytearray(open(path, "rb").read())
    blob[-1] ^= 0x01
    os.chmod(path, 0o640)
    with open(path, "wb") as fh:
        fh.write(bytes(blob))

    r = client.get(
        f"/api/engagements/{eng_id}/evidence/{entry['evidence_id']}/content", headers=OWNER
    )
    assert r.status_code == 409
    assert "integrity" in r.json()["detail"]
    [failed] = _audit(db, eng_id, "evidence.integrity_failed")
    assert failed["evidence_id"] == entry["evidence_id"]
    assert _audit(db, eng_id, "evidence.downloaded") == []


def test_a_container_run_without_an_evidence_key_fails_before_sealing(env):
    from khandaq import worker

    client, db, settings = env
    eng_id, tid = _engagement(client, "no-key")
    run = _queue(client, eng_id, tid)
    previous, settings.evidence_key = settings.evidence_key, ""
    try:
        worker.drain(db, runner=FakeRunner())
    finally:
        settings.evidence_key = previous
    after = _run(client, eng_id, run["id"])
    assert after["state"] == "failed"
    assert "KHANDAQ_EVIDENCE_KEY" in after["reject_reason"]
    assert client.get(f"/api/engagements/{eng_id}/ledger", headers=OWNER).json()["entries"] == []


def test_an_unreachable_evidence_store_is_a_503_not_a_crash(env, monkeypatch):
    """Found by the deployment smoke script (spec 019): a store outage surfaced as a 500."""
    from khandaq.evidence_store import EvidenceStoreError
    from khandaq.routers import evidence as evidence_router

    client, db, _ = env
    eng_id, _, entry = _executed_run(client, db, "download-store-down")

    class DownStore:
        def get(self, object_key):
            raise EvidenceStoreError("object store get failed: EndpointConnectionError")

    monkeypatch.setattr(evidence_router, "store_from_settings", lambda settings: DownStore())
    r = client.get(
        f"/api/engagements/{eng_id}/evidence/{entry['evidence_id']}/content", headers=OWNER
    )
    assert r.status_code == 503
    assert r.json()["detail"] == "evidence store unavailable; try again later"
    assert _audit(db, eng_id, "evidence.downloaded") == []


def test_leftovers_of_a_container_run_are_looked_for_whatever_the_settings(monkeypatch):
    """Spec 032: a run started while container runs were enabled may have left a forwarder
    behind even if they are disabled now. Only an in-process adapter is known to leave nothing."""
    from khandaq import runs
    from khandaq.models import Run

    asked: list[str] = []
    monkeypatch.setattr(runs, "remove_run_leftovers", lambda run_id: asked.append(run_id) or False)
    # Container runs are off, whatever the environment of the test run says.
    monkeypatch.setattr(runs.get_settings(), "forwarder_image", "")
    assert runs._leftovers_removed(Run(id="run_c", adapter="garak")) is False
    assert runs._leftovers_removed(Run(id="run_gone", adapter="no-longer-registered")) is False
    assert runs._leftovers_removed(Run(id="run_e", adapter="echo")) is True
    assert asked == ["run_c", "run_gone"]
