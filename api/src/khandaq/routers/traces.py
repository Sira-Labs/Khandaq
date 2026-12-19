"""Imported runtime telemetry and the incident timeline (spec 049).

Importing an OpenTelemetry GenAI or Langfuse trace export needs the `operator` or `owner`
engagement role; reading the traces and the timeline is open to any member. Nothing here edits
or deletes a stored span, and no route returns prompt or completion text (the export's text is
never stored).
"""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool

from .. import traces
from ..deps import EngagementAccess, require_engagement_role
from ..schemas import (
    SpanOut,
    TimelineEntryOut,
    TimelineOut,
    TraceImportOut,
    TraceOut,
    TraceSummaryOut,
)

router = APIRouter(prefix="/api/engagements", tags=["traces"])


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


@router.post("/{engagement_id}/traces/import", response_model=TraceImportOut, status_code=201)
async def import_traces(
    request: Request,
    access: EngagementAccess = Depends(require_engagement_role("owner", "operator")),
) -> TraceImportOut:
    """Take an OTLP JSON (GenAI) or Langfuse trace export into this engagement (spec 049)."""
    raw = await _body(request, traces.MAX_IMPORT_BYTES)
    try:
        export = await run_in_threadpool(traces.parse_export, raw)
    except traces.TraceImportError as e:
        raise HTTPException(422, str(e)) from e
    row = traces.store(access.session, access.engagement.id, access.user, export)
    access.session.commit()
    return TraceImportOut(
        import_id=row.id,
        source=row.source,
        payload_sha256=row.payload_sha256,
        payload_bytes=row.payload_bytes,
        spans_total=row.spans_total,
        spans_kept=row.spans_kept,
        spans_stored=row.spans_stored,
        spans_duplicate=row.spans_duplicate,
        spans_skipped=row.spans_skipped,
        traces=row.traces,
        imported_at=row.created_at.astimezone(dt.UTC),
    )


@router.get("/{engagement_id}/traces", response_model=list[TraceSummaryOut])
def list_traces(
    access: EngagementAccess = Depends(require_engagement_role()),
) -> list[TraceSummaryOut]:
    """The imported traces of the engagement, newest last span first."""
    summaries = traces.trace_summaries(access.session, access.engagement.id)
    return [TraceSummaryOut.model_validate(summary) for summary in summaries]


@router.get("/{engagement_id}/traces/{trace_id}", response_model=TraceOut)
def get_trace(
    trace_id: str,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> TraceOut:
    """One trace's stored spans in time order; 404 when this engagement has none of it."""
    spans = traces.trace_spans(access.session, access.engagement.id, trace_id)
    if spans is None:
        raise HTTPException(404, "trace not found in this engagement")
    return TraceOut(trace_id=trace_id, spans=[SpanOut.model_validate(span) for span in spans])


def _utc(value: dt.datetime | None, name: str) -> dt.datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise HTTPException(422, f"'{name}' needs a time zone (RFC 3339)")
    return value.astimezone(dt.UTC)


@router.get("/{engagement_id}/incident-timeline", response_model=TimelineOut)
def incident_timeline(
    since: dt.datetime | None = Query(default=None, alias="from"),
    until: dt.datetime | None = Query(default=None, alias="to"),
    trace_id: str | None = None,
    limit: int = Query(default=200, ge=1, le=500),
    access: EngagementAccess = Depends(require_engagement_role()),
) -> TimelineOut:
    """Canonical findings and imported spans in time order (spec 049), read-only."""
    since = _utc(since, "from")
    until = _utc(until, "to")
    if since is not None and until is not None and since > until:
        raise HTTPException(422, "'from' is after 'to'")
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
