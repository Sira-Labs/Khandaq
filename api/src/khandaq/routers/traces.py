"""Imported runtime telemetry and the incident timeline (spec 049).

Importing an OpenTelemetry GenAI or Langfuse trace export needs the `operator` or `owner`
engagement role; reading the traces and the timeline is open to any member. Nothing here edits
or deletes a stored span, and no route returns prompt or completion text (the export's text is
never stored).
"""

from __future__ import annotations

import asyncio
import datetime as dt

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from .. import traces
from ..deps import EngagementAccess, effective_role, require_engagement_role
from ..ledger import lock_engagement
from ..models import Engagement, User
from ..schemas import (
    SpanOut,
    TimelineEntryOut,
    TimelineOut,
    TraceImportOut,
    TraceOut,
    TraceSummaryOut,
)
from ..settings import get_settings

router = APIRouter(prefix="/api/engagements", tags=["traces"])

# How long one import's body may take to arrive: a trickled body must not hold a request, and the
# memory already received, for ever (as an artefact upload, spec 034).
IMPORT_SECONDS = 600.0


class _Imports:
    """Imports this process is holding in memory. Counted on the event loop only (the check and
    the increment have no await between them), so it needs no lock."""

    in_flight = 0


_imports = _Imports()


async def _body(request: Request, limit: int) -> bytes:
    """The request body, refused with 413 as soon as it passes ``limit`` bytes (as artefacts)."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"the import exceeds {limit} bytes")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, f"the import exceeds {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _still_writer(session: Session, user_id: str, engagement_id: str) -> User:
    """The body may have taken minutes to arrive. Whoever was an `owner` or `operator` when it
    began must still be one now: enabled, on the allow-list, and with that role here."""
    settings = get_settings()
    user = session.get(User, user_id, populate_existing=True)
    # The allow-list applies wherever sign-in is real; the development login has none.
    listed = settings.email_allowed(user.email) if user is not None and settings.is_prod else True
    if user is None or user.disabled or not listed:
        raise HTTPException(403, "no access: this account can no longer import")
    if effective_role(session, user, engagement_id) not in ("owner", "operator"):
        raise HTTPException(403, "requires one of: owner, operator")
    return user


def _open_engagement(session: Session, engagement_id: str) -> Engagement:
    """The engagement, reloaded under the lock that closing takes: a close cannot commit behind
    an import that read it as open, and an import cannot commit after a close (spec 049)."""
    engagement = session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(404, "engagement not found")
    lock_engagement(session, engagement_id)
    session.refresh(engagement)
    if engagement.state == "closed":
        raise HTTPException(409, "a closed engagement takes no traces")
    return engagement


def _store_and_commit(
    session: Session, engagement_id: str, user_id: str, export: traces.Export
) -> dict[str, object]:
    """The synchronous part of an import — store, audit, commit and the response's fields — run
    in the thread pool so a wait on PostgreSQL never stalls the event loop.

    The body can take minutes, so the caller's role and the engagement's state are read again
    here, under the lock closing takes, before anything is stored or audited."""
    user = _still_writer(session, user_id, engagement_id)
    _open_engagement(session, engagement_id)
    row = traces.store(session, engagement_id, user, export)
    session.commit()
    # After the commit the row is expired; reading its fields here (still in the worker thread)
    # reloads them without a query on the event loop.
    return {
        "import_id": row.id,
        "source": row.source,
        "payload_sha256": row.payload_sha256,
        "payload_bytes": row.payload_bytes,
        "spans_total": row.spans_total,
        "spans_kept": row.spans_kept,
        "spans_stored": row.spans_stored,
        "spans_duplicate": row.spans_duplicate,
        "spans_skipped": row.spans_skipped,
        "traces": row.traces,
        "imported_at": row.created_at.astimezone(dt.UTC),
    }


@router.post("/{engagement_id}/traces/import", response_model=TraceImportOut, status_code=201)
async def import_traces(
    request: Request,
    access: EngagementAccess = Depends(require_engagement_role("owner", "operator")),
) -> TraceImportOut:
    """Take an OTLP JSON (GenAI) or Langfuse trace export into this engagement (spec 049)."""
    engagement_id, user_id = access.engagement.id, access.user.id
    if access.engagement.state == "closed":
        raise HTTPException(409, "a closed engagement takes no traces")
    # Authorisation is decided; give the connection back while a possibly slow body arrives.
    await run_in_threadpool(access.session.rollback)
    settings = get_settings()
    # A slot is taken before a byte of the body is read and kept until the import is stored:
    # each import holds its body in memory, so their number is what bounds the total.
    if _imports.in_flight >= settings.trace_max_imports:
        raise HTTPException(
            429, "too many imports at once; try again shortly", headers={"Retry-After": "30"}
        )
    _imports.in_flight += 1
    try:
        try:
            async with asyncio.timeout(IMPORT_SECONDS):
                raw = await _body(request, traces.MAX_IMPORT_BYTES)
        except TimeoutError:
            raise HTTPException(
                408, f"the import did not arrive within {IMPORT_SECONDS:.0f}s"
            ) from None
        try:
            export = await run_in_threadpool(traces.parse_export, raw)
        except traces.TraceImportError as e:
            raise HTTPException(422, str(e)) from e
        out = await run_in_threadpool(
            _store_and_commit, access.session, engagement_id, user_id, export
        )
    finally:
        _imports.in_flight -= 1
    return TraceImportOut.model_validate(out)


@router.get("/{engagement_id}/traces", response_model=list[TraceSummaryOut])
def list_traces(
    limit: int = Query(default=200, ge=1, le=500),
    access: EngagementAccess = Depends(require_engagement_role()),
) -> list[TraceSummaryOut]:
    """The imported traces of the engagement, newest last span first, at most ``limit``."""
    summaries = traces.trace_summaries(access.session, access.engagement.id, limit=limit)
    return [TraceSummaryOut.model_validate(summary) for summary in summaries]


def _read_trace(session: Session, engagement_id: str, trace_id: str) -> TraceOut:
    """One trace's stored spans in time order; 404 when this engagement has none of it.

    Shared by the path route and the query route so both read the same trace the same way: a
    32-hex id case-insensitively, the answer carrying the stored id.
    """
    # No stored span can hold a NUL (the import refuses one), and PostgreSQL refuses the query.
    if "\x00" in trace_id:
        raise HTTPException(404, "trace not found in this engagement")
    spans = traces.trace_spans(session, engagement_id, trace_id)
    if spans is None:
        raise HTTPException(404, "trace not found in this engagement")
    return TraceOut(
        trace_id=spans[0].trace_id, spans=[SpanOut.model_validate(span) for span in spans]
    )


@router.get("/{engagement_id}/traces/{trace_id:path}", response_model=TraceOut)
def get_trace(
    trace_id: str,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> TraceOut:
    """One trace's stored spans in time order; 404 when this engagement has none of it.

    ``trace_id`` is a path parameter, so a Langfuse trace id that holds a slash (``gateway/chat``)
    is read through its URL-encoded form instead of being cut at the slash. A 32-hex id is read
    case-insensitively and the answer carries the stored id.
    """
    return _read_trace(access.session, access.engagement.id, trace_id)


@router.get("/{engagement_id}/trace", response_model=TraceOut)
def get_trace_by_query(
    trace_id: str = Query(min_length=1),
    access: EngagementAccess = Depends(require_engagement_role()),
) -> TraceOut:
    """One trace, named in the query string instead of the path (spec 049 follow-up).

    A browser normalises a dot segment out of a path (``.`` and ``..``, their ``%2E`` forms too),
    so a Langfuse trace id that is only dots cannot reach the path route; the query string
    carries every id as given. The lookup is the path route's: scoped to the engagement, a
    32-hex id in either case, 404 when the engagement has none of it. A blank id is 422.
    """
    if not trace_id.strip():
        raise HTTPException(422, "'trace_id' must not be blank")
    return _read_trace(access.session, access.engagement.id, trace_id)


def _utc(value: dt.datetime | None, name: str) -> dt.datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise HTTPException(422, f"'{name}' needs a time zone (RFC 3339)")
    try:
        return value.astimezone(dt.UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise HTTPException(422, f"'{name}' is out of range") from exc


@router.get("/{engagement_id}/incident-timeline", response_model=TimelineOut)
def incident_timeline(
    since: dt.datetime | None = Query(default=None, alias="from"),
    until: dt.datetime | None = Query(default=None, alias="to"),
    trace_id: str | None = Query(default=None, min_length=1),
    limit: int = Query(default=200, ge=1, le=500),
    access: EngagementAccess = Depends(require_engagement_role()),
) -> TimelineOut:
    """Canonical findings and imported spans in time order (spec 049), read-only."""
    since = _utc(since, "from")
    until = _utc(until, "to")
    if since is not None and until is not None and since > until:
        raise HTTPException(422, "'from' is after 'to'")
    # No stored span can hold a NUL (the import refuses one), and PostgreSQL refuses the query.
    if trace_id is not None and "\x00" in trace_id:
        raise HTTPException(422, "'trace_id' cannot contain a NUL")
    # A blank (whitespace-only) filter matches nothing stored: refuse it instead of hiding findings.
    if trace_id is not None and not trace_id.strip():
        raise HTTPException(422, "'trace_id' must not be blank")
    entries, truncated = traces.timeline(
        access.session,
        access.engagement.id,
        since=since,
        until=until,
        trace_id=trace_id,
        limit=limit,
    )
    return TimelineOut(
        engagement_id=access.engagement.id,
        since=since,
        until=until,
        truncated=truncated,
        entries=[TimelineEntryOut.model_validate(entry) for entry in entries],
    )
