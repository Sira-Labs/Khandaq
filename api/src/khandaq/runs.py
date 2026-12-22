"""Run creation and execution (spec 005, spec 012, spec 014).

Creating a run applies the **same scope lock** as spec 002 on the run path: an out-of-scope call is
recorded as a `rejected` run and audited, and nothing is launched. An authorised run executes its
adapter, seals the evidence into the ledger (spec 004), normalises and deduplicates the findings
through the Rust core (spec 003), persists the canonical findings, and is audited throughout.

Two paths (spec 012, ADR-0015):

- **Builtin** adapters (the in-process ``echo``) run synchronously in the request.
- **Container** adapters are committed ``queued`` (``run.queued``) and announced with
  ``NOTIFY khandaq_runs``. The worker claims the oldest queued run with ``FOR UPDATE SKIP LOCKED``,
  **re-checks the scope lock at claim time** (the engagement may have been paused, the scope
  narrowed or the window closed since), and then executes it exactly like a builtin run.

Record durability (code review, 2026-10-02): the run row and ``run.started`` are **committed
before** the adapter touches the target, and any later failure is recorded in a fresh transaction.
Results are persisted under a per-engagement lock, which serialises ledger appends and cross-run
deduplication between concurrent runs. Evidence bytes are stored encrypted and write-once before
their hash is sealed (spec 014, ADR-0016).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import logging
import re
import time
from collections.abc import Callable, Iterator

import khandaq_core as kc
from sqlalchemy import Engine, and_, create_engine, exists, not_, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.pool import NullPool

from . import artefacts, audit, egress_forwarder, guardrail, target_credentials
from .adapters import (
    AdapterManifest,
    all_manifests,
    build_run_request,
    get_manifest,
    get_runner,
)
from .adapters.docker import (
    DockerRunner,
    LeftoversError,
    RunnerError,
    daemon_id,
    remove_run_leftovers,
)
from .artefacts import ArtefactError
from .campaign_diff import record_diff
from .credential_values import CredentialError, redact
from .deps import EngagementAccess
from .evidence_crypto import Keyring
from .evidence_store import EvidenceStore, retain, store_from_settings
from .ledger import lock_engagement, seal_evidence
from .mapping_overlay import current_overlay, provenance
from .models import AuditLog, Engagement, Finding, Run, Scope, Target, User
from .scope import evaluate
from .settings import Settings, get_settings

NOTIFY_CHANNEL = "khandaq_runs"
log = logging.getLogger("khandaq.runs")
# JSONB refuses a lone surrogate (no UTF-8 bytes) and U+0000 ("unsupported Unicode escape
# sequence"): both are replaced with U+FFFD in a stored copy (review of #116).
_UNSTORABLE = re.compile("[\ud800-\udfff\x00]")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class RunError(Exception):
    """Raised for client errors during run creation (mapped to HTTP by the router)."""

    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail
        super().__init__(detail)


def _refuse(access: EngagementAccess, status: int, detail: str, **context: str) -> RunError:
    """Audit a refusal that happens before a run row exists (unknown adapter, foreign target), so
    probing for another engagement's target ids leaves a trace."""
    audit.record(
        access.session,
        action="run.refused",
        actor=access.user,
        engagement_id=access.engagement.id,
        detail={"reason": detail, **context},
    )
    access.session.commit()
    return RunError(status, detail)


def scope_refusal(
    session: Session, engagement: Engagement, target: Target | None, params: dict
) -> str | None:
    """Why the scope lock refuses this run now, or ``None`` if it may proceed (default deny)."""
    if target is None or target.engagement_id != engagement.id:
        return "the target no longer exists in this engagement"
    if engagement.state != "active":
        return f"engagement is '{engagement.state}', not active"
    scope_row = session.get(Scope, engagement.id)
    if scope_row is None:
        return "no scope defined for this engagement"
    decision = evaluate(
        allow=scope_row.allow,
        deny=scope_row.deny,
        roe=scope_row.roe,
        target_type=target.type,
        target_spec=target.spec,
        params=params,
        now=_now(),
    )
    return None if decision.allowed else decision.reason


def forwarder_pace(manifest: AdapterManifest, params: dict | None) -> object | None:
    """The declared ``rate_per_minute`` the run's egress forwarder will hold, or ``None`` when the
    run is not paced by it (spec 032 §4). Not yet validated: see ``usable_pace``."""
    if not manifest.forwarder_paced:
        return None
    return (params or {}).get("rate_per_minute")


def usable_pace(value: object) -> bool:
    """Whether the forwarder can pace at this rate: a finite number above 0 whose interval
    (``60 / rate``) is finite too. It is the forwarder's own rule, so the two agree."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return egress_forwarder.usable_pace(value)


def _capped(roe: dict | None) -> bool:
    return (roe or {}).get("max_requests_per_minute") is not None


def adapter_refusal(
    manifest: AdapterManifest, roe: dict | None, params: dict | None = None
) -> str | None:
    """Why this adapter cannot honour the engagement's rules of engagement, or ``None``
    (specs 027 and 032).

    The scope lock checks the requested ``rate_per_minute`` against the cap; this checks that the
    rate will actually be held: by the adapter itself (``paces_requests``) or by the run's egress
    forwarder (``forwarder_paced``). An adapter with neither is refused rather than trusted to
    stay under the cap.
    """
    pace = forwarder_pace(manifest, params)
    if pace is not None and not usable_pace(pace):
        # Also without a cap: a declared rate is kept, and this one cannot be.
        return (
            f"adapter '{manifest.name}' is paced by the run's forwarder, which needs a"
            f" rate_per_minute above 0 and at most {egress_forwarder.MAX_PACE:g}, got {pace!r}:"
            " a rate of 0/min lets the run send nothing, and one above that cannot be counted"
        )
    if not _capped(roe) or manifest.paces_requests or pace is not None:
        return None
    return (
        f"adapter '{manifest.name}' cannot hold the rules of engagement's request-rate limit;"
        " use an adapter that paces its requests, or an engagement without a rate limit"
    )


def run_refusal(
    session: Session,
    engagement: Engagement,
    target: Target | None,
    manifest: AdapterManifest,
    params: dict,
) -> str | None:
    """The scope lock, then the adapter's ability to honour the rules of engagement."""
    clash = param_key_clash(params)
    if clash is not None:
        return clash
    reason = scope_refusal(session, engagement, target, params)
    if reason is not None:
        return reason
    scope_row = session.get(Scope, engagement.id)
    reason = adapter_refusal(manifest, scope_row.roe if scope_row is not None else None, params)
    if reason is not None or target is None:
        return reason
    return input_refusal(session, engagement, target, manifest, params)


_ARTEFACT_TYPES = ("model_artifact", "dataset")


def dataset_target(session: Session, engagement_id: str, params: dict) -> Target | None:
    """The `dataset` target an offline run names in ``dataset_target_id``, if it is one of this
    engagement's dataset targets."""
    target_id = (params or {}).get("dataset_target_id")
    if not isinstance(target_id, str) or not target_id:
        return None
    target = session.get(Target, target_id)
    if target is None or target.engagement_id != engagement_id or target.type != "dataset":
        return None
    return target


def input_refusal(
    session: Session,
    engagement: Engagement,
    target: Target,
    manifest: AdapterManifest,
    params: dict,
) -> str | None:
    """Why this adapter cannot run on this target with the content it would need, or ``None``
    (spec 035).

    An offline adapter runs on the stored contents its manifest names (spec 037): the model,
    and for some a dataset. The dataset is a second target of the run, so the scope lock decides
    it exactly as it decided the first: default deny, with the same parameters. Stored content
    gives no permission; missing content refuses. A content the adapter does not declare is
    never handed over, so a run may not name a target for it either.
    """
    if not manifest.offline:
        # A container adapter reaches its target over the network; stored content has none.
        if target.type in _ARTEFACT_TYPES and not manifest.builtin:
            return f"adapter '{manifest.name}' needs a network target, not a {target.type}"
        if manifest.corpus:
            # The guardrail harness (spec 045) replays its corpus against the guardrail in front
            # of an agent: its one target is an `agent` target, under the same scope rules.
            if target.type != "agent":
                return (
                    f"adapter '{manifest.name}' replays a guardrail corpus against an agent "
                    f"target, not a {target.type}"
                )
            return guardrail.corpus_refusal(params)
        return None
    if target.type != "model_artifact":
        return f"adapter '{manifest.name}' runs on a model_artifact target, not a {target.type}"
    wanted_targets = {"model": target}
    if "dataset" in manifest.inputs:
        dataset = dataset_target(session, engagement.id, params)
        if dataset is None:
            return "dataset: 'dataset_target_id' must name a dataset target of this engagement"
        reason = scope_refusal(session, engagement, dataset, params)
        if reason is not None:
            return f"dataset: {reason}"
        wanted_targets["dataset"] = dataset
    elif "dataset_target_id" in (params or {}):
        # It would be neither checked nor used: the run's record must not name it.
        return f"dataset: adapter '{manifest.name}' takes no dataset; remove 'dataset_target_id'"
    scope_row = session.get(Scope, engagement.id)
    allow = (scope_row.allow if scope_row is not None else None) or {}
    for name in manifest.inputs:
        wanted = wanted_targets[name]
        try:
            digest = artefacts.declared_digest(wanted)
        except ArtefactError as exc:
            return f"{name}: {exc.detail}"
        # The lock also lets a target in by its `location`, which Khandaq never fetches or
        # checks. Content is run only if the scope names its digest: otherwise a target with an
        # allowed location and any digest at all would bring that content into a run.
        entries = allow.get(wanted.type) or []
        if not any(isinstance(e, dict) and e.get("digest") == digest for e in entries):
            return (
                f"{name}: the scope allows {wanted.type} '{digest}' by no rule that names its "
                "digest; content is run only when an allow rule names its digest"
            )
        if artefacts.get(session, wanted.id) is None:
            return f"{name}: no content is stored for target {wanted.id}; upload it first"
    return None


def _reject(session: Session, run: Run, reason: str, actor: User | None, **detail) -> None:
    run.state = "rejected"
    run.reject_reason = reason
    audit.record(
        session,
        action="run.rejected",
        actor=actor,
        engagement_id=run.engagement_id,
        detail={"run_id": run.id, "adapter": run.adapter, "reason": reason, **detail},
    )


def _start(
    session: Session,
    run: Run,
    target: Target,
    manifest: AdapterManifest,
    actor: User | None,
    **detail,
) -> None:
    """Mark the run running and audit it, including whether it will carry the target's credential
    (spec 028): ``injected``, ``none``, or ``not_accepted`` when the adapter takes none."""
    run.state = "running"
    run.started_at = _now()
    # Started by code that records the daemon: until it does, nothing of the run is on any.
    run.docker_daemon = DAEMON_NOT_REACHED
    detail["credential"] = target_credentials.planned_use(session, target, manifest)
    pace = forwarder_pace(manifest, run.params)
    if pace is not None:
        detail["paced_per_minute"] = pace  # the rate the run's forwarder holds (spec 032)
    if manifest.offline:
        # Which bytes this run is about: the digest each declared input's target declares
        # (specs 035 and 037).
        detail["inputs"] = {"model": target.spec.get("digest")}
        if "dataset" in manifest.inputs:
            dataset = dataset_target(session, run.engagement_id, run.params or {})
            detail["inputs"]["dataset"] = dataset.spec.get("digest") if dataset else None
    audit.record(
        session,
        action="run.started",
        actor=actor,
        engagement_id=run.engagement_id,
        detail={"run_id": run.id, "adapter": run.adapter, **detail},
    )


def storable_params(params: dict) -> dict:
    """The request as PostgreSQL JSONB can store it.

    JSON allows a lone surrogate (``"\\ud800"``), which has no UTF-8 bytes, and a NUL, which
    JSONB refuses: storing the run row would raise before the refusal is recorded. The refusal
    itself is decided on the original params (spec 045: a corpus prompt holding a lone
    surrogate is refused as not text); the stored copy replaces such a character with U+FFFD.
    Two keys can then read alike (`"\\ud800"` and `"\\ufffd"`): the second is kept under a
    numbered key (`"\\ufffd (2)"`) instead of replacing the first, and `param_key_clash`
    refuses such a request (review of #116).
    """
    safe = _jsonb_safe(params)
    assert isinstance(safe, dict)  # noqa: S101 - params is a dict
    return safe


def _stored_key(stored: dict, safe: str) -> str:
    """``safe``, or a numbered variant of it when the dict already holds that key."""
    name = safe
    number = 2
    while name in stored:
        name = f"{safe} ({number})"
        number += 1
    return name


def _jsonb_safe(value: object) -> object:
    if isinstance(value, str):
        # A lone surrogate is not text: one U+FFFD stands for each (a real character outside
        # the BMP is a single code point in Python and is not in this range). A NUL is
        # replaced too: JSONB refuses it.
        return _UNSTORABLE.sub("\ufffd", value)
    if isinstance(value, dict):
        stored: dict = {}
        for key, item in value.items():
            safe_key = _jsonb_safe(key)
            name = safe_key if isinstance(safe_key, str) else str(key)
            stored[_stored_key(stored, name)] = _jsonb_safe(item)
        return stored
    if isinstance(value, list):
        return [_jsonb_safe(v) for v in value]
    return value


def param_key_clash(params: object) -> str | None:
    """Why two keys of the request would be stored as one, or ``None``.

    Only a key holding a lone surrogate can become another key's text after U+FFFD replaces it;
    the request is refused rather than stored with an entry renamed (``param_key_clash``).
    """
    if isinstance(params, dict):
        seen: dict[str, str] = {}
        for key in params:
            safe = _jsonb_safe(key)
            name = safe if isinstance(safe, str) else str(key)
            if name in seen and seen[name] != key:
                return f"params: keys {seen[name]!r} and {key!r} store as the same key {name!r}"
            seen[name] = key
        for item in params.values():
            reason = param_key_clash(item)
            if reason is not None:
                return reason
    elif isinstance(params, list):
        for item in params:
            reason = param_key_clash(item)
            if reason is not None:
                return reason
    return None


def _new_run(
    session: Session,
    engagement: Engagement,
    target: Target,
    adapter_name: str,
    adapter_version: str | None,
    params: dict,
    campaign_id: str | None = None,
) -> Run:
    run = Run(
        engagement_id=engagement.id,
        adapter=adapter_name,
        adapter_version=adapter_version,
        target_id=target.id,
        params=storable_params(params),
        state="queued",
        campaign_id=campaign_id,
    )
    session.add(run)
    session.flush()
    return run


def _queue(session: Session, run: Run, actor: User | None, **detail) -> None:
    audit.record(
        session,
        action="run.queued",
        actor=actor,
        engagement_id=run.engagement_id,
        detail={"run_id": run.id, "adapter": run.adapter, **detail},
    )
    session.execute(text(f"NOTIFY {NOTIFY_CHANNEL}"))  # delivered on commit


def queue_run(
    session: Session,
    engagement: Engagement,
    target: Target,
    adapter_name: str,
    params: dict,
    *,
    actor: User | None,
    campaign_id: str | None = None,
) -> Run:
    """Create a run for the worker: ``rejected`` by the scope lock (audited) or ``queued``
    (audited). Builtin adapters are queued too; the worker executes them. Caller commits.

    The campaign scheduler's entry point (spec 016): a scheduled run passes the same scope lock and
    leaves the same trail as one a person starts."""
    manifest = get_manifest(adapter_name)
    if manifest is None:
        raise ValueError(f"unknown adapter '{adapter_name}'")
    run = _new_run(session, engagement, target, adapter_name, manifest.version, params, campaign_id)
    context = {"campaign_id": campaign_id} if campaign_id else {}
    reason = run_refusal(session, engagement, target, manifest, params)
    if reason is not None:
        _reject(session, run, reason, actor, **context)
    else:
        _queue(session, run, actor, **context)
    return run


def create_run(access: EngagementAccess, *, adapter_name: str, target_id: str, params: dict) -> Run:
    """Create a run: rejected (scope), executed now (builtin), or queued for the worker."""
    session: Session = access.session
    eng = access.engagement

    manifest = get_manifest(adapter_name)
    if manifest is None:
        raise _refuse(access, 422, f"unknown adapter '{adapter_name}'", adapter=adapter_name)
    target = session.get(Target, target_id)
    if target is None or target.engagement_id != eng.id:
        raise _refuse(access, 404, "target not found in this engagement", target_id=target_id)

    run = _new_run(session, eng, target, adapter_name, manifest.version, params)
    reason = run_refusal(session, eng, target, manifest, params)
    if reason is not None:
        _reject(session, run, reason, access.user)
        session.commit()
        session.refresh(run)
        return run

    if not manifest.builtin:
        _queue(session, run, access.user)
        session.commit()
        session.refresh(run)
        return run

    # Builtin: make the record durable BEFORE anything reaches the target, then run it here.
    _start(session, run, target, manifest, access.user)
    session.commit()
    return execute_run(session, run.id, actor=access.user)


def claim_next_run(session: Session) -> str | None:
    """Worker: take the oldest queued run, re-check its scope, and mark it running or rejected.

    Returns the id of a run that is now ``running`` (committed), or ``None`` when the queue is
    empty or the claimed run was rejected. ``SKIP LOCKED`` makes concurrent workers take
    different runs.

    A paced run of an engagement with a rate cap waits (stays ``queued``) while another paced run
    of that engagement is running: each holds its own run's rate (a forwarder for
    ``forwarder_paced``, the adapter itself for one that paces its requests over the network), so
    two side by side would exceed the engagement's cap together (spec 032 §6, spec 045 §8).
    """
    paced = [m.name for m in all_manifests() if m.holds_rate_per_run]
    held_back: list[str] = []  # runs another worker's paced run got in front of, this call
    while len(held_back) <= _MAX_HELD_BACK:
        claimed = _claim_one(session, paced, held_back)
        if claimed is not _HELD_BACK:
            return claimed
    return None


_HELD_BACK = "held back"
_MAX_HELD_BACK = 20


def _claim_one(session: Session, paced: list[str], held_back: list[str]) -> str | None:
    """One attempt of ``claim_next_run``. Returns ``_HELD_BACK`` (and notes the run) when the
    oldest claimable run has to wait after all, so the caller goes on to the next one instead of
    reporting an empty queue."""
    run = session.scalars(
        select(Run)
        .where(
            Run.state == "queued",
            Run.id.not_in(held_back),
            not_(_waits_for_paced_run(paced)),
        )
        .order_by(Run.created_at, Run.id)
        .with_for_update(skip_locked=True)
        .limit(1)
    ).first()
    if run is None:
        session.rollback()
        return None
    engagement = session.get(Engagement, run.engagement_id)
    target = session.get(Target, run.target_id) if run.target_id else None
    if engagement is None:  # pragma: no cover - engagements are never deleted
        raise RuntimeError(f"run {run.id} has no engagement")
    manifest = get_manifest(run.adapter)
    if manifest is None:
        reason: str | None = f"adapter '{run.adapter}' is no longer available"
    else:
        reason = run_refusal(session, engagement, target, manifest, run.params or {})
    if reason is not None or target is None or manifest is None:
        _reject(session, run, reason or "the target or the adapter is gone", None, at="claim")
        session.commit()
        return None
    if manifest.holds_rate_per_run:
        # The query above skips a run that has to wait, but two workers can each pick one of two
        # queued runs at the same moment. Under the engagement lock only the first starts. The
        # lock is taken whether or not a cap was read above: a cap may be committed between that
        # read and the start, and of two claims that both read "no cap" the second one must see
        # it and the first one's run.
        lock_engagement(session, engagement.id)
        run_id = run.id
        # The lock may have been waited for. What was decided before the wait is decided again
        # on what is true now: an authorised window can have closed, the scope can have changed.
        session.expire_all()
        reason = run_refusal(session, engagement, target, manifest, run.params or {})
        if reason is not None:
            _reject(session, run, reason, None, at="claim")
            session.commit()
            return None
        scope_row = session.get(Scope, engagement.id)
        capped = scope_row is not None and _capped(scope_row.roe)
        if capped and session.scalar(
            select(_other_paced_run_is_running(run.engagement_id, run_id, paced))
        ):
            session.rollback()  # stays queued; taken once the running one has ended
            held_back.append(run_id)
            return _HELD_BACK
    _start(session, run, target, manifest, None, by="worker")
    session.commit()
    return run.id


def _other_paced_run_is_running(engagement_id, run_id, paced: list[str]):
    other = aliased(Run)
    return exists().where(
        other.engagement_id == engagement_id,
        other.id != run_id,
        other.state == "running",
        other.adapter.in_(paced),
    )


def _waits_for_paced_run(paced: list[str]):
    """SQL condition: this queued run holds its rate per run, its engagement has a rate cap, and
    another such run of that engagement is running."""
    capped = exists().where(
        Scope.engagement_id == Run.engagement_id,
        Scope.roe["max_requests_per_minute"].astext.is_not(None),
    )
    return and_(
        Run.adapter.in_(paced),
        capped,
        _other_paced_run_is_running(Run.engagement_id, Run.id, paced),
    )


# How long after its claim a run may still start its tool. Everything from here on is bounded
# (the runner's own limits and the adapter timeout), and recovery's cutoff allows for this budget
# on top of them, so a run that starts is never taken for a lost one while it is running.
START_BUDGET = dt.timedelta(minutes=5)


class StartedTooLate(Exception):
    """The run did not reach the start of its tool within ``START_BUDGET`` of its claim."""


class HoldLost(Exception):
    """The worker no longer holds the run it is about to start a tool for."""


def _may_still_start(session: Session, run: Run) -> bool:
    """The fence in front of the tool (spec 032 §7). The steps before it (reloading the target,
    reading a credential) have no deadline of their own. If they took so long that recovery has
    already ended the run, nothing may start now: the engagement's next paced run may be running.
    ``False`` when the run is no longer ``running``; raises ``StartedTooLate`` when it still is
    but its budget is spent, so that it fails here instead of racing recovery."""
    session.refresh(run)
    if run.state != "running":
        log.error("run %s was ended while it was being prepared; it is not started", run.id)
        return False
    if run.started_at is not None and _now() - run.started_at > START_BUDGET:
        raise StartedTooLate(
            f"the run was not ready to start within {START_BUDGET.total_seconds():.0f}s "
            "of its claim"
        )
    return True


_RUN_HOLD = "SELECT {call}(hashtextextended(:key, 0))"


def _hold_key(run_id: str) -> dict[str, str]:
    return {"key": f"khandaq.run:{run_id}"}


_hold_engines: dict[URL, Engine] = {}


def _hold_engine(session: Session) -> Engine:
    """An engine without a pool, for the holds only. A hold lives as long as its run. Taken
    from the request pool, it would be a second connection for a caller that already has one:
    enough builtin runs at once would each keep one and wait for another, and the API would stop
    answering until the pool's timeout."""
    url = session.get_bind().engine.url
    engine = _hold_engines.get(url)
    if engine is None:
        engine = _hold_engines.setdefault(url, create_engine(url, poolclass=NullPool))
    return engine


@contextlib.contextmanager
def _holding(session: Session, run_id: str) -> Iterator[Callable[[], bool]]:
    """Hold the run for as long as a worker is executing it (spec 032 §7).

    A session-level advisory lock on a connection of its own: it survives the commits of the
    execution and is released when this block ends, or by the database when the worker's process
    or connection is gone. Recovery tries the same lock and leaves a run alone while it is held,
    so no step of a live run, however long it blocks, can be mistaken for a lost worker.

    Yields a check that the hold is still there: the lock goes with its backend, and the worker
    would not otherwise notice.
    """
    connection = _hold_engine(session).connect()

    def still_held() -> bool:
        try:
            held = connection.execute(
                text(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                    "AND pid = pg_backend_pid() AND granted"
                )
            ).scalar_one()
            connection.rollback()
        except SQLAlchemyError:
            return False
        return bool(held)

    try:
        connection.execute(text(_RUN_HOLD.format(call="pg_advisory_lock")), _hold_key(run_id))
        connection.commit()  # the lock belongs to the connection, not to this transaction
        yield still_held
    finally:
        try:
            connection.execute(text(_RUN_HOLD.format(call="pg_advisory_unlock")), _hold_key(run_id))
            connection.commit()
        except SQLAlchemyError:
            # The release did not go through. If the backend is still alive it still has the
            # lock, and back in the pool it would keep the run held for good: a rollback does
            # not release a session-level lock. Ending the backend does.
            log.warning("run %s: the hold's connection was lost before its release", run_id)
            connection.invalidate()
        finally:
            connection.close()


def _held_by_a_live_worker(session: Session, run_id: str) -> bool:
    """Whether a worker is executing the run right now. Takes the hold for the rest of this
    transaction when nobody has it, so a worker cannot begin while recovery ends the run."""
    free = session.execute(
        text(_RUN_HOLD.format(call="pg_try_advisory_xact_lock")), _hold_key(run_id)
    ).scalar_one()
    return not free


def _offline_inputs(
    session: Session, run: Run, target: Target, manifest: AdapterManifest, settings: Settings
) -> dict[str, bytes] | None:
    """The verified contents an offline run is handed, or ``None`` for any other adapter."""
    if not manifest.offline:
        return None
    contents = {"model": artefacts.read_artefact(session, target, settings)}
    if "dataset" in manifest.inputs:
        dataset = dataset_target(session, run.engagement_id, run.params or {})
        if dataset is None:
            raise ArtefactError(409, "the run's dataset target is gone")
        contents["dataset"] = artefacts.read_artefact(session, dataset, settings)
    return contents


def execute_run(session: Session, run_id: str, *, actor: User | None = None, runner=None) -> Run:
    """Execute a ``running`` run and record the outcome; every failure ends in ``failed``, except
    a run whose containers could not be removed, which stays ``running`` (``_keep_running``).
    The run is held for the whole execution, so recovery leaves it alone (``_holding``)."""
    with contextlib.ExitStack() as stack:
        try:
            still_held = stack.enter_context(_holding(session, run_id))
        except SQLAlchemyError as exc:
            # The hold could not be taken (no connection, or the lock statement failed). Nothing
            # was started. Whoever calls this owns the run, so nobody else will execute it: it
            # fails here, audited, instead of staying `running` until recovery finds it.
            log.error("run %s could not be held for its execution: %s", run_id, type(exc).__name__)
            run = session.get(Run, run_id)
            if run is None:  # pragma: no cover - the running row was committed before execution
                raise
            return _fail(
                session, run.engagement_id, run_id, "the run could not be held for execution", actor
            )
        return _execute(session, run_id, actor=actor, runner=runner, still_held=still_held)


def _execute(
    session: Session,
    run_id: str,
    *,
    actor: User | None,
    runner,
    still_held: Callable[[], bool],
) -> Run:
    # Read again now that the run is held: the session may have loaded the row before (the API
    # creates and executes a built-in run in one session), and recovery may have ended it since.
    run = session.get(Run, run_id, populate_existing=True)
    if run is None:  # pragma: no cover - the running row was committed before execution
        raise RuntimeError(f"run {run_id} does not exist")
    if run.state != "running":
        # Recovery ended it before this worker held it. Its record stands: nothing is prepared,
        # so nothing here can fail and write a second ending over the first.
        return run
    eng_id = run.engagement_id
    credential: str | None = None
    try:
        # Inside the boundary: reloading the target or the manifest can fail too.
        target = session.get(Target, run.target_id) if run.target_id else None
        manifest = get_manifest(run.adapter)
        if target is None or manifest is None:
            raise ValueError("the target or the adapter is gone")
        settings = get_settings()
        # An offline adapter gets the stored content of its two targets, each returned only if
        # it still matches the digest its target declares (specs 034 and 035).
        inputs = _offline_inputs(session, run, target, manifest, settings)
        # The request never carries the credential (spec 028 §7): runners and adapters may log it.
        request = build_run_request(
            run_id, eng_id, target.type, target.spec, run.params or {}, inputs
        )
        target_id = target.id
        # Only this run's own target, only if run.started recorded `injected`; an unusable
        # credential fails the run instead of running without one.
        credential = target_credentials.load_for_run(session, run, target, settings)
        active = runner or get_runner(manifest, settings)
        if isinstance(active, DockerRunner):
            # Before the first container exists: recovery must know on which daemon to look, and
            # the record says which image reference the run was started from (specs 032, 058).
            run.docker_daemon = daemon_id(active.cli)
            run.adapter_image = active.image_ref()
            session.commit()
        if not still_held():
            # The hold's backend is gone, so recovery may take the run at any moment and let the
            # engagement's next paced run start: no tool is started for it from here.
            raise HoldLost("the worker lost its hold on the run before the tool started")
        if not _may_still_start(session, run):
            return run  # recovery ended it meanwhile: its record stands, nothing is started
        if inputs is not None:
            artifacts = active.run(request, inputs=inputs)
        elif credential is None:
            artifacts = active.run(request)
        else:
            artifacts = active.run(request, credential=credential)
    except ArtefactError as exc:
        return _fail(session, eng_id, run_id, f"stored content unusable: {exc.detail}", actor)
    except CredentialError as exc:
        return _fail(session, eng_id, run_id, f"target credential unusable: {exc.detail}", actor)
    except LeftoversError as exc:
        return _keep_running(session, eng_id, run_id, str(exc), actor)
    except StartedTooLate as exc:
        return _fail(session, eng_id, run_id, str(exc), actor)
    except HoldLost as exc:
        return _fail(session, eng_id, run_id, str(exc), actor)
    except Exception as exc:  # third-party tool execution: every failure is recorded, never lost
        # The runner redacts what the adapter returned; this covers any other text on the way out.
        return _fail(session, eng_id, run_id, redact(f"adapter failed: {exc}", credential), actor)

    try:
        # A success is recorded only for a run that is still `running`, decided under its row
        # lock as a failure is (`_fail`) and as recovery decides: a worker that lost its hold
        # and came back late may find the run ended by recovery. That ending and its one audit
        # entry stand, and nothing of this run is sealed as evidence behind it. The row lock is
        # taken before the engagement lock, the order recovery uses, and kept until the commit.
        locked = session.get(Run, run_id, with_for_update=True, populate_existing=True)
        if locked is None:  # pragma: no cover - the running row was committed before execution
            raise LookupError(f"run {run_id} vanished before its result could be recorded")
        if locked.state != "running":
            session.rollback()
            log.error(
                "run %s was already ended (%s); its result here is not recorded",
                run_id,
                locked.state,
            )
            return locked
        result = _persist_results(session, eng_id, run_id, target_id, artifacts)
        run.state = "succeeded"
        run.ended_at = _now()
        if run.campaign_id is not None:  # spec 016: the diff exists exactly when the run succeeded
            record_diff(session, run)
        audit.record(
            session,
            action="run.succeeded",
            actor=actor,
            engagement_id=eng_id,
            detail={"run_id": run_id, **result},
        )
        session.commit()  # also releases the engagement lock
    except (SQLAlchemyError, ValueError, LookupError, TypeError, OSError) as exc:
        # Bad adapter output (schema/validation), evidence storage (spec 014: no key, a conflicting
        # object, an object-store error), or a database error.
        error = redact(f"recording results failed: {exc}", credential)
        return _fail(session, eng_id, run_id, error, actor)

    session.refresh(run)
    return run


_LEFTOVERS_AT_RECOVERY = "the lost run's containers or network could not be removed"


def _audit_cleanup_failed_once(
    session: Session, run: Run, error: str, actor: User | None = None
) -> None:
    """Audit ``run.cleanup_failed`` for this run unless it already is: recovery comes back every
    few minutes, and the trail should say that the run is stuck, not how often it was looked at."""
    already = session.scalar(
        select(
            exists().where(
                AuditLog.engagement_id == run.engagement_id,
                AuditLog.action == "run.cleanup_failed",
                AuditLog.detail["run_id"].astext == run.id,
            )
        )
    )
    if not already:
        audit.record(
            session,
            action="run.cleanup_failed",
            actor=actor,
            engagement_id=run.engagement_id,
            detail={"run_id": run.id, "error": error},
        )


def _leftovers_removed(run: Run) -> bool:
    """Whether nothing of a lost container run is left on the Docker host."""
    manifest = get_manifest(run.adapter)
    if manifest is not None and manifest.builtin:
        return True  # ran in-process, left nothing
    if run.docker_daemon == DAEMON_NOT_REACHED:
        return True  # it never got as far as Docker: nothing to ask a daemon about
    # Whatever this deployment is configured to start now: the run was started by a worker that
    # could, and removal needs only the names derived from the run id.
    return remove_run_leftovers(run.id)


# What migration 0014 writes for a run that was already `running`: its containers are on some
# daemon, and nothing recorded which.
DAEMON_UNRECORDED = "unrecorded"
# What ``_start`` writes: the run is claimed and has not reached Docker. The daemon's id replaces
# it before the first object is created. NULL is neither: a run claimed by a worker from before
# the daemon was recorded, which may have containers anywhere.
DAEMON_NOT_REACHED = "none"
_DAEMON_UNKNOWN = "it is not known which Docker daemon holds the lost run's containers"


class _ThisDaemon:
    """Where a lost run's containers are, seen from this worker: ``True`` on the Docker daemon it
    talks to, ``False`` on another one, ``None`` when that cannot be told. The daemon is asked at
    most once per recovery, and only if a run names one."""

    def __init__(self) -> None:
        self._id: str | None = None
        self._asked = False

    def __call__(self, run: Run) -> bool | None:
        manifest = get_manifest(run.adapter)
        if manifest is not None and manifest.builtin:
            return True  # ran in-process: there is nothing anywhere
        if run.docker_daemon == DAEMON_NOT_REACHED:
            return True  # it never got as far as Docker
        if run.docker_daemon is None or run.docker_daemon == DAEMON_UNRECORDED:
            return None  # started by code that recorded nothing: it can be on any daemon
        if not self._asked:
            self._asked = True
            try:
                self._id = daemon_id()
            except RunnerError as exc:
                log.error("recovery cannot tell which Docker daemon this is: %s", exc)
        if self._id is None:
            return None
        return self._id == run.docker_daemon


# How long one recovery pass may take before it hands back to the worker's queue (plus the run
# it is at), and where the next pass takes up.
RECOVERY_BUDGET = dt.timedelta(seconds=60)
# The position is the run's place in the order, not its id: the run a pass stopped at may have
# been recovered by it, and the next pass must still start behind where it was.
_recovery_resume_after: tuple[dt.datetime, str] | None = None


def recover_stale_runs(
    session: Session,
    *,
    older_than: dt.timedelta,
    leftovers_removed: Callable[[Run], bool] = _leftovers_removed,
    on_this_daemon: Callable[[Run], bool | None] | None = None,
    budget: dt.timedelta | None = RECOVERY_BUDGET,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Worker start: fail runs left ``running`` longer than any run can take (a lost worker).

    The lost worker never cleaned up, so the run's containers are removed first (spec 032): its
    forwarder could otherwise keep relaying beside the next paced run of the engagement. A run
    whose leftovers cannot be removed stays ``running``, which keeps holding that next run back,
    is audited once as ``run.cleanup_failed`` and is tried again at the next recovery.

    One pass takes at most ``budget`` plus the run it is at: the worker does this between two
    runs, and many stale runs whose removal is slow must not keep it from its queue. A pass that
    ran out of time is taken up at the next one after the run it stopped at, so a run that keeps
    failing at the front cannot keep the ones behind it from being looked at.
    """
    global _recovery_resume_after
    cutoff = _now() - older_than
    stale = Run.state == "running", Run.started_at < cutoff
    places = [
        (started_at, run_id)
        for run_id, started_at in session.execute(
            select(Run.id, Run.started_at).where(*stale).order_by(Run.started_at, Run.id)
        ).all()
        if started_at is not None  # true of every stale run; the column itself is nullable
    ]
    if _recovery_resume_after is not None:
        at = sum(1 for place in places if place <= _recovery_resume_after)
        places = places[at:] + places[:at]
    _recovery_resume_after = None
    candidates = [run_id for _, run_id in places]
    here = on_this_daemon or _ThisDaemon()
    session.rollback()  # the list is only a hint: each run is judged again under its own lock
    failed = 0
    deadline = None if budget is None else clock() + budget.total_seconds()
    for position, run_id in enumerate(candidates):
        if deadline is not None and position and clock() >= deadline:
            _recovery_resume_after = places[position - 1]
            log.warning(
                "recovery looked at %d of %d stale runs in its time; the rest at the next pass",
                position,
                len(candidates),
            )
            break
        # One run per transaction, so a run that is left alone keeps no row lock while the
        # containers of the others are removed: its live worker can record its result at once.
        run = session.scalars(
            select(Run).where(Run.id == run_id, *stale).with_for_update(skip_locked=True)
        ).first()
        if run is None:  # ended meanwhile, or another worker is at it
            session.rollback()
            continue
        if _held_by_a_live_worker(session, run.id):
            # Old enough to look lost, but its worker is alive and inside it: removing its
            # containers now would kill a live run, and failing it would let another start.
            log.warning("run %s is past the cutoff but a worker still holds it", run.id)
            session.rollback()
            continue
        where = here(run)
        if where is None:
            # Not known to be here: a removal that found nothing would prove nothing. The run
            # stays `running`, audited once, until the daemon can be told (or, for a run from
            # before the daemon was recorded, until an operator has looked: see the spec).
            log.error("run %s was lost and its Docker daemon is not known", run.id)
            _audit_cleanup_failed_once(session, run, _DAEMON_UNKNOWN)
            session.commit()
            continue
        if not where:
            # Its containers are on another Docker host. Looking here would find nothing and
            # call the run clean while its forwarder still relays there: it is left to a worker
            # on that host, and stays `running` (which holds the next paced run back) until then.
            log.warning(
                "run %s was lost on another Docker daemon (%s); a worker there must recover it",
                run.id,
                run.docker_daemon,
            )
            session.rollback()
            continue
        if not leftovers_removed(run):
            log.error("run %s was lost and its containers could not be removed", run.id)
            _audit_cleanup_failed_once(session, run, _LEFTOVERS_AT_RECOVERY)
            session.commit()
            continue
        run.state = "failed"
        run.ended_at = _now()
        run.reject_reason = "the worker lost the run (still running past the timeout)"
        audit.record(
            session,
            action="run.failed",
            engagement_id=run.engagement_id,
            detail={"run_id": run.id, "error": run.reject_reason},
        )
        session.commit()
        failed += 1
    return failed


_ERROR_CHARS, _ERROR_HEAD = 500, 140


def _brief(error: str) -> str:
    """An error cut to the recorded length, keeping its start and its end. A tool's last lines say
    why it stopped (a 401 from the target, for instance); its first lines only say that it began."""
    if len(error) <= _ERROR_CHARS:
        return error
    gap = " … "
    return error[:_ERROR_HEAD] + gap + error[-(_ERROR_CHARS - _ERROR_HEAD - len(gap)) :]


def _fail(session: Session, engagement_id: str, run_id: str, error: str, actor: User | None) -> Run:
    """Record a failed run in a fresh transaction (the current one may be unusable).

    Only a run that is still ``running``, decided under its row lock: when the worker's hold was
    lost, recovery may have ended the run already, and then that ending and its one audit entry
    stand. Nothing is written over them."""
    session.rollback()
    run = session.get(Run, run_id, with_for_update=True, populate_existing=True)
    if run is None:  # pragma: no cover - the running row was committed before execution
        raise RuntimeError(f"run {run_id} vanished before its failure could be recorded")
    if run.state != "running":
        session.rollback()
        log.error(
            "run %s was already ended (%s); its failure here is not recorded", run_id, run.state
        )
        return run
    run.state = "failed"
    run.ended_at = _now()
    run.reject_reason = brief = _brief(error)
    audit.record(
        session,
        action="run.failed",
        actor=actor,
        engagement_id=engagement_id,
        detail={"run_id": run_id, "error": brief},
    )
    session.commit()
    session.refresh(run)
    return run


def _keep_running(
    session: Session, engagement_id: str, run_id: str, error: str, actor: User | None
) -> Run:
    """The run is over but its containers could not be removed (spec 032): its forwarder may
    still be relaying, so the run stays ``running``, which keeps holding back the engagement's
    next paced run, and whatever it returned is dropped. Recovery removes the leftovers and fails
    the run once it is past the timeout. Audited, in a fresh transaction."""
    session.rollback()
    # Under the run's row lock, which recovery takes too: if the worker's hold was lost, both
    # can come to record this for the same run, and the trail gets one entry, not two.
    run = session.get(Run, run_id, with_for_update=True, populate_existing=True)
    if run is None:  # pragma: no cover - the running row was committed before execution
        raise RuntimeError(f"run {run_id} vanished before its state could be recorded")
    if run.state != "running":
        session.rollback()  # recovery ended it meanwhile, after removing what was left
        return run
    log.error("run %s: %s; it stays running until they are removed", run_id, error)
    _audit_cleanup_failed_once(session, run, error, actor)
    session.commit()
    session.refresh(run)
    return run


def _persist_results(
    session: Session, engagement_id: str, run_id: str, target_id: str, artifacts: dict
) -> dict:
    """Seal evidence and store findings under the engagement lock; the caller commits."""
    lock_engagement(session, engagement_id)

    # A guardrail-replay run's report is its measurement (spec 045): validated against the corpus
    # in the run's params and recorded in this transaction, before anything is sealed. A report
    # that is missing or disagrees with the corpus raises, and the run fails with nothing sealed.
    run = session.get(Run, run_id)
    manifest = get_manifest(run.adapter) if run is not None else None
    if run is not None and manifest is not None and manifest.corpus:
        guardrail.record(session, run, artifacts)

    # Seal each evidence artefact; map the adapter's local ids to persisted evidence ids.
    local_to_id: dict[str, str] = {}
    store: EvidenceStore | None = None
    keyring: Keyring | None = None
    for ev in artifacts["evidence"]:
        if "content" in ev:  # container runs return the bytes: store them encrypted, then seal
            if keyring is None or store is None:
                settings = get_settings()
                keyring = Keyring.from_settings(settings)  # no key → the run fails before sealing
                store = store_from_settings(settings)
            retain(store, keyring, ev["object_key"], ev["content"], ev["sha256"])
        evidence, _ = seal_evidence(
            session,
            engagement_id=engagement_id,
            run_id=run_id,
            kind=ev["kind"],
            object_key=ev["object_key"],
            sha256=ev["sha256"],
            bytes_=ev.get("bytes", 0),
            redacted=ev.get("redacted", False),
        )
        local_to_id[ev["local_id"]] = evidence.id

    # Identity fields are set by the server, never trusted from the adapter: the fingerprint uses
    # target_ref, so it names the real target row rather than an adapter-chosen label.
    raw = []
    overlay = current_overlay()
    mapped_with = provenance()
    for f in artifacts["findings"]:
        f["engagement_id"] = engagement_id
        f["run_id"] = run_id
        f["target_ref"] = target_id
        f["x-khandaq"]["evidence"] = [local_to_id[k] for k in f.pop("_evidence_local", [])]
        kc.validate_finding(json.dumps(f))
        # The tool's framework ids plus the core table's, or an explicit `unmapped` marker
        # (spec 020, ADR-0012). Mappings are not identity (ADR-0013): no fingerprint moves.
        f["x-khandaq"]["mappings"] = json.loads(
            kc.merge_mappings(json.dumps(f), overlay.text if overlay else None)
        )
        f["x-khandaq"]["mapping_table"] = mapped_with
        raw.append(f)
    result = json.loads(kc.dedup(json.dumps(raw)))

    new, linked = 0, 0
    for cf in result["canonical"]:
        existing = session.scalars(
            select(Finding).where(
                Finding.engagement_id == engagement_id,
                Finding.fingerprint == cf["fingerprint"],
                Finding.canonical.is_(True),
            )
        ).first()
        session.add(
            Finding(
                engagement_id=engagement_id,
                run_id=run_id,
                fingerprint=cf["fingerprint"],
                canonical=existing is None,
                dedup_of=existing.id if existing is not None else None,
                rule_id=cf["rule_id"],
                title=cf.get("title"),
                severity=cf["severity"],
                confidence=cf.get("confidence", "firm"),
                body=cf,
                status="open",  # triage is the analyst's call, never the tool's
            )
        )
        if existing is None:
            new += 1
        else:
            _merge_into(existing, cf)
            linked += 1
    return {"findings": new, "linked_to_existing": linked, "duplicates": result["duplicates"]}


def _merge_into(canonical: Finding, duplicate: dict) -> None:
    """Fold a later run's duplicate into the engagement's canonical finding (ADR-0003): union the
    tools that found it and the evidence that backs it."""
    body = canonical.body
    xk = body.setdefault("x-khandaq", {})
    dup_xk = duplicate.get("x-khandaq", {})
    tools = set(xk.get("also_found_by", [])) | set(dup_xk.get("also_found_by", []))
    dup_tool = (duplicate.get("source") or {}).get("tool")
    own_tool = (body.get("source") or {}).get("tool")
    if dup_tool and dup_tool != own_tool:
        tools.add(dup_tool)
    xk["also_found_by"] = sorted(tools)
    evidence = list(xk.get("evidence", []))
    evidence += [e for e in dup_xk.get("evidence", []) if e not in evidence]
    xk["evidence"] = evidence
    flag_modified(canonical, "body")
