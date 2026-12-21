"""Imported runtime telemetry and the incident timeline (spec 049).

Two exports become one shape: an OpenTelemetry GenAI trace export (OTLP JSON, spans with
``gen_ai.*`` attributes) and a Langfuse trace export (``GENERATION`` observations). A kept span
keeps its identifiers, its timing, the documented ``gen_ai.*`` scalars, its token counts and a
digest of what it carried — never the prompt or the completion. The control plane stores the
spans per engagement and offers the timeline of findings and spans.

This module is the whole logic: parsing and validation (pure), storage, and the read views.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, NoReturn

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from . import audit
from .models import Finding, IncidentSpan, Run, TraceImport, User, new_id

SOURCES = ("otel-genai", "langfuse")
MAX_IMPORT_BYTES = 2_000_000
# The scalars a span keeps; prompt, completion, message and tool attributes are never read.
OTEL_SYSTEM = ("gen_ai.system", "gen_ai.provider.name")
OTEL_OPERATION = ("gen_ai.operation.name",)
OTEL_MODEL = ("gen_ai.request.model", "gen_ai.response.model")
OTEL_INPUT_TOKENS = ("gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens")
OTEL_OUTPUT_TOKENS = ("gen_ai.usage.output_tokens", "gen_ai.usage.completion_tokens")
MAX_NAME_CHARS = 300
MAX_SYSTEM_CHARS = 100
MAX_OPERATION_CHARS = 100
MAX_MODEL_CHARS = 200
MAX_ID_CHARS = 128
# An OTel trace id is 32 hex chars; such an id is read case-insensitively (spec 049).
_HEX32_ID = re.compile(r"[0-9a-fA-F]{32}")
# The range of the Integer columns the token counts are stored in.
MAX_TOKEN_COUNT = 2_147_483_647
# A kept time must stay inside years 1..9999 in every session time zone (offsets reach
# +-14 h), because PostgreSQL returns `timestamptz` in the session's zone and psycopg cannot
# build a datetime outside years 1..9999: one span at the edge would break every read.
EARLIEST_YEAR = 2
LATEST_YEAR = 9998
# Most spans one INSERT statement carries. A row binds 16 parameters and a PostgreSQL
# statement has room for 65,535, so more than 4,095 rows in one statement fail.
SPAN_INSERT_CHUNK = 1_000
HEX = frozenset("0123456789abcdef")


class TraceImportError(ValueError):
    """The export is not one this module accepts; the message says why."""


@dataclass(frozen=True)
class Span:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    operation: str | None
    system: str | None
    model: str | None
    status: str
    started_at: dt.datetime
    ended_at: dt.datetime
    input_tokens: int | None
    output_tokens: int | None
    content_sha256: str


@dataclass
class Export:
    """A validated export, ready to store: its source, digest, spans and counts."""

    source: str
    payload_sha256: str
    payload_bytes: int
    spans: list[Span] = field(default_factory=list)
    spans_total: int = 0
    spans_kept: int = 0
    spans_skipped: int = 0


@dataclass
class SpanEntry:
    span_id: str
    parent_span_id: str | None
    trace_id: str
    name: str
    operation: str | None
    system: str | None
    model: str | None
    status: str
    started_at: dt.datetime
    ended_at: dt.datetime
    duration_ms: float
    input_tokens: int | None
    output_tokens: int | None
    content_sha256: str
    import_id: str


@dataclass
class TraceSummary:
    trace_id: str
    spans: int
    first_started_at: dt.datetime
    last_ended_at: dt.datetime
    models: list[str]
    error_spans: int
    input_tokens: int | None
    output_tokens: int | None


@dataclass
class TimelineEntry:
    kind: str  # "finding" | "span"
    at: dt.datetime
    # finding
    finding_id: str | None = None
    run_id: str | None = None
    rule_id: str | None = None
    title: str | None = None
    severity: str | None = None
    status: str | None = None
    # span
    trace_id: str | None = None
    span_id: str | None = None
    name: str | None = None
    operation: str | None = None
    model: str | None = None
    span_status: str | None = None
    duration_ms: float | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


# --- digests and scalars -------------------------------------------------------------------------


def canonical_digest(value: Any) -> str:
    """``sha256:`` + hex of the compact, key-sorted, ASCII-escaped JSON of ``value``."""
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _payload_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _text(value: Any, where: str, what: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TraceImportError(f"{where}: {what} must be a non-empty string")
    if len(value) > limit:
        raise TraceImportError(f"{where}: {what} is longer than {limit} chars")
    if "\x00" in value:
        raise TraceImportError(f"{where}: {what} holds a NUL, which is not text")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        # JSON allows "\ud800"; it has no UTF-8 bytes and no text column can hold it.
        raise TraceImportError(
            f"{where}: {what} holds a lone surrogate, which is not text"
        ) from None
    return value


def _optional_text(value: Any, where: str, what: str, limit: int) -> str | None:
    if value is None:
        return None
    return _text(value, where, what, limit)


def _decimal(value: Any) -> int | None:
    """The integer of an int or an ASCII decimal string of at most 20 digits; ``None`` for
    anything else (``1.0``, ``True``, a superscript digit, a float, a 5,000-digit string that
    ``int()`` would refuse)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 20:
        return int(value)
    return None


def _hex_id(value: Any, where: str, what: str, length: int) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(c not in HEX for c in value.lower())
    ):
        raise TraceImportError(f"{where}: {what} must be {length} hex chars")
    return value.lower()


def _nanos_time(value: Any, where: str, what: str) -> tuple[int, dt.datetime]:
    nanos = _decimal(value)
    if nanos is None:
        raise TraceImportError(f"{where}: {what} must be a unix-nanos integer")
    if nanos <= 0:
        raise TraceImportError(f"{where}: {what} must be positive")
    seconds, fraction = divmod(nanos, 1_000_000_000)
    try:
        at = dt.datetime.fromtimestamp(seconds, dt.UTC).replace(microsecond=fraction // 1000)
    except (OverflowError, OSError, ValueError) as exc:
        raise TraceImportError(f"{where}: {what} is out of range") from exc
    if not EARLIEST_YEAR <= at.year <= LATEST_YEAR:
        raise TraceImportError(f"{where}: {what} is out of range")
    return nanos, at


def _iso_time(value: Any, where: str, what: str) -> dt.datetime:
    if not isinstance(value, str) or not value.strip():
        raise TraceImportError(f"{where}: {what} must be an ISO 8601 time")
    try:
        at = dt.datetime.fromisoformat(value)
    except ValueError as exc:
        raise TraceImportError(f"{where}: {what} is not an ISO 8601 time") from exc
    if at.tzinfo is None:
        raise TraceImportError(f"{where}: {what} carries no time zone")
    try:
        at = at.astimezone(dt.UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise TraceImportError(f"{where}: {what} is out of range") from exc
    if not EARLIEST_YEAR <= at.year <= LATEST_YEAR:
        raise TraceImportError(f"{where}: {what} is out of range")
    return at


def _list_field(container: dict, key: str, where: str) -> list:
    """A list field of the export: missing or null is empty, anything else must be a list."""
    value = container.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise TraceImportError(f"{where}.{key} must be a list")
    return value


# --- OpenTelemetry GenAI (OTLP JSON) -------------------------------------------------------------


def _otel_attributes(span: dict, where: str) -> dict[str, dict]:
    """The span's attributes by key. Structure is checked; no value is interpreted here."""
    raw = span.get("attributes")
    if raw is None:
        return {}
    if not isinstance(raw, list):
        raise TraceImportError(f"{where}: attributes must be a list")
    indexed: dict[str, dict] = {}
    for index, item in enumerate(raw):
        if not isinstance(item, dict) or not isinstance(item.get("key"), str):
            raise TraceImportError(f"{where}: attribute {index} is not a {{key, value}} object")
        value = item.get("value")
        if value is not None and not isinstance(value, dict):
            # The key is not echoed: it may hold a lone surrogate, which no message can carry.
            raise TraceImportError(f"{where}: attribute {index} has no value object")
        indexed[item["key"]] = value or {}
    return indexed


def _otel_string(
    attrs: dict[str, dict], keys: tuple[str, ...], where: str, limit: int
) -> str | None:
    for key in keys:
        if key not in attrs:
            continue
        return _text(attrs[key].get("stringValue"), where, f"attribute {key}", limit)
    return None


def _otel_int(attrs: dict[str, dict], keys: tuple[str, ...], where: str) -> int | None:
    for key in keys:
        if key not in attrs:
            continue
        parsed = _decimal(attrs[key].get("intValue"))
        if parsed is None or parsed < 0:
            raise TraceImportError(f"{where}: attribute {key} must be a non-negative integer")
        if parsed > MAX_TOKEN_COUNT:
            raise TraceImportError(f"{where}: attribute {key} is above {MAX_TOKEN_COUNT}")
        return parsed
    return None


def _otel_status(span: dict, where: str) -> str:
    status = span.get("status")
    if status is None:
        return "unset"
    if not isinstance(status, dict):
        raise TraceImportError(f"{where}: status must be an object")
    code = status.get("code", 0)
    if isinstance(code, bool) or not isinstance(code, int) or code not in (0, 1, 2):
        raise TraceImportError(f"{where}: status.code must be the integer 0, 1 or 2")
    return {0: "unset", 1: "ok", 2: "error"}[code]


def _parse_otel_span(span: dict, attrs: dict[str, dict], where: str) -> Span:
    trace_id = _hex_id(span.get("traceId"), where, "traceId", 32)
    span_id = _hex_id(span.get("spanId"), where, "spanId", 16)
    parent = span.get("parentSpanId")
    parent_id = None if parent in (None, "") else _hex_id(parent, where, "parentSpanId", 16)
    name = _text(span.get("name"), where, "name", MAX_NAME_CHARS)
    start_nanos, started_at = _nanos_time(span.get("startTimeUnixNano"), where, "startTimeUnixNano")
    end_nanos, ended_at = _nanos_time(span.get("endTimeUnixNano"), where, "endTimeUnixNano")
    if end_nanos < start_nanos:
        raise TraceImportError(f"{where}: endTimeUnixNano is before startTimeUnixNano")
    return Span(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_id,
        name=name,
        operation=_otel_string(attrs, OTEL_OPERATION, where, MAX_OPERATION_CHARS),
        system=_otel_string(attrs, OTEL_SYSTEM, where, MAX_SYSTEM_CHARS),
        model=_otel_string(attrs, OTEL_MODEL, where, MAX_MODEL_CHARS),
        status=_otel_status(span, where),
        started_at=started_at,
        ended_at=ended_at,
        input_tokens=_otel_int(attrs, OTEL_INPUT_TOKENS, where),
        output_tokens=_otel_int(attrs, OTEL_OUTPUT_TOKENS, where),
        content_sha256=canonical_digest(span.get("attributes") or []),
    )


def _parse_otel(payload: dict) -> tuple[list[Span], int, int]:
    spans: list[Span] = []
    total = skipped = 0
    resource_spans = payload.get("resourceSpans")
    if not isinstance(resource_spans, list):
        raise TraceImportError("resourceSpans must be a list")
    for r_index, resource in enumerate(resource_spans):
        if not isinstance(resource, dict):
            raise TraceImportError(f"resourceSpans[{r_index}] is not an object")
        scope_spans = _list_field(resource, "scopeSpans", f"resourceSpans[{r_index}]")
        for s_index, scope in enumerate(scope_spans):
            if not isinstance(scope, dict):
                raise TraceImportError(
                    f"resourceSpans[{r_index}].scopeSpans[{s_index}] is not an object"
                )
            scope_where = f"resourceSpans[{r_index}].scopeSpans[{s_index}]"
            raw_spans = _list_field(scope, "spans", scope_where)
            for p_index, span in enumerate(raw_spans):
                where = f"resourceSpans[{r_index}].scopeSpans[{s_index}].spans[{p_index}]"
                if not isinstance(span, dict):
                    raise TraceImportError(f"{where} is not an object")
                attrs = _otel_attributes(span, where)
                total += 1
                if not any(key.startswith("gen_ai.") for key in attrs):
                    skipped += 1
                    continue
                spans.append(_parse_otel_span(span, attrs, where))
    return spans, total, skipped


# --- Langfuse ------------------------------------------------------------------------------------


def _langfuse_usage(usage: Any, where: str) -> tuple[int | None, int | None]:
    if usage is None:
        return None, None
    if not isinstance(usage, dict):
        raise TraceImportError(f"{where}: usage must be an object")
    pair: list[int | None] = []
    for key in ("input", "output"):
        value = usage.get(key)
        if value is None:
            pair.append(None)
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise TraceImportError(f"{where}: usage.{key} must be a non-negative integer")
        if value > MAX_TOKEN_COUNT:
            raise TraceImportError(f"{where}: usage.{key} is above {MAX_TOKEN_COUNT}")
        pair.append(value)
    return pair[0], pair[1]


def _langfuse_traces(payload: dict) -> list[dict]:
    observations = payload.get("observations")
    if observations is not None:
        if not isinstance(observations, list):
            raise TraceImportError("export.observations must be a list")
        return [payload]
    traces = payload.get("traces")
    if not isinstance(traces, list):
        raise TraceImportError("traces must be a list of Langfuse traces")
    for index, trace in enumerate(traces):
        if not isinstance(trace, dict):
            raise TraceImportError(f"traces[{index}] is not an object")
    return traces


def _parse_langfuse(payload: dict) -> tuple[list[Span], int, int]:
    spans: list[Span] = []
    total = skipped = 0
    for t_index, trace in enumerate(_langfuse_traces(payload)):
        where = f"traces[{t_index}]"
        trace_id = _text(trace.get("id"), where, "id", MAX_ID_CHARS)
        observations = _list_field(trace, "observations", where)
        for o_index, obs in enumerate(observations):
            here = f"{where}.observations[{o_index}]"
            if not isinstance(obs, dict):
                raise TraceImportError(f"{here} is not an object")
            total += 1
            if obs.get("type") != "GENERATION":
                skipped += 1
                continue
            named_trace = obs.get("traceId")
            if named_trace is not None and named_trace != trace_id:
                raise TraceImportError(f"{here}: traceId names another trace than {trace_id!r}")
            span_id = _text(obs.get("id"), here, "id", MAX_ID_CHARS)
            parent_id = _optional_text(
                obs.get("parentObservationId"), here, "parentObservationId", MAX_ID_CHARS
            )
            name = _text(obs.get("name"), here, "name", MAX_NAME_CHARS)
            started_at = _iso_time(obs.get("startTime"), here, "startTime")
            ended_at = _iso_time(obs.get("endTime"), here, "endTime")
            if ended_at < started_at:
                raise TraceImportError(f"{here}: endTime is before startTime")
            model = _optional_text(obs.get("model"), here, "model", MAX_MODEL_CHARS)
            level = obs.get("level")
            if level is not None and not isinstance(level, str):
                raise TraceImportError(f"{here}: level must be a string")
            input_tokens, output_tokens = _langfuse_usage(obs.get("usage"), here)
            spans.append(
                Span(
                    trace_id=trace_id,
                    span_id=span_id,
                    parent_span_id=parent_id,
                    name=name,
                    operation="generation",
                    system=None,
                    model=model,
                    status="error" if level == "ERROR" else "ok",
                    started_at=started_at,
                    ended_at=ended_at,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    content_sha256=canonical_digest(
                        {"input": obs.get("input"), "output": obs.get("output")}
                    ),
                )
            )
    return spans, total, skipped


# --- parsing, storing, reading -------------------------------------------------------------------


def _non_json_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not a JSON number")


def parse_export(raw: bytes) -> Export:
    """Validate an export body whole and return its spans and counts (pure).

    Raises TraceImportError for anything that is not one of the two exports or holds a malformed
    kept span; nothing partial is returned.
    """
    if len(raw) > MAX_IMPORT_BYTES:
        raise TraceImportError(f"the import is above {MAX_IMPORT_BYTES:,} bytes")
    try:
        # parse_constant refuses NaN/Infinity (not JSON); ValueError also catches the decoder's
        # integer-digit limit on a very long number; RecursionError a body nested deep enough
        # to run out of stack.
        payload = json.loads(raw.decode("utf-8"), parse_constant=_non_json_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise TraceImportError(f"the import body is not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise TraceImportError("not an OTLP JSON or Langfuse trace export")
    if isinstance(payload.get("resourceSpans"), list):
        source = "otel-genai"
        spans, total, skipped = _parse_otel(payload)
    elif isinstance(payload.get("observations"), list) or isinstance(payload.get("traces"), list):
        source = "langfuse"
        spans, total, skipped = _parse_langfuse(payload)
    else:
        raise TraceImportError("not an OTLP JSON or Langfuse trace export")
    return Export(
        source=source,
        payload_sha256=_payload_digest(raw),
        payload_bytes=len(raw),
        spans=spans,
        spans_total=total,
        spans_kept=len(spans),
        spans_skipped=skipped,
    )


def store(session: Session, engagement_id: str, user: User, export: Export) -> TraceImport:
    """Store a validated export in the engagement (the caller commits) and audit it once.

    A span already stored for this engagement (same trace id and span id) is left unchanged and
    counted in ``spans_duplicate``; the import row records what happened. The insert is
    conflict-aware (``ON CONFLICT DO NOTHING`` on the unique key), so two overlapping imports of
    the same span store it once and the second import counts it as a duplicate rather than failing.
    """
    trace_ids = {span.trace_id for span in export.spans}
    row = TraceImport(
        engagement_id=engagement_id,
        source=export.source,
        payload_sha256=export.payload_sha256,
        payload_bytes=export.payload_bytes,
        spans_total=export.spans_total,
        spans_kept=export.spans_kept,
        # Provisional: every kept span counts as a duplicate until the insert says otherwise
        # (the row's checks hold at every flush: stored + duplicate = kept).
        spans_stored=0,
        spans_duplicate=export.spans_kept,
        spans_skipped=export.spans_skipped,
        traces=len(trace_ids),
        imported_by=user.id,
    )
    session.add(row)
    session.flush()  # the import's id, for the spans' foreign key
    stored = 0
    # In chunks: one statement cannot bind more than 65,535 parameters (4,095 spans of 16).
    for start in range(0, len(export.spans), SPAN_INSERT_CHUNK):
        chunk = export.spans[start : start + SPAN_INSERT_CHUNK]
        result = session.execute(
            pg_insert(IncidentSpan)
            .values(
                [
                    {
                        "id": new_id("isp"),
                        "engagement_id": engagement_id,
                        "import_id": row.id,
                        "trace_id": span.trace_id,
                        "span_id": span.span_id,
                        "parent_span_id": span.parent_span_id,
                        "name": span.name,
                        "operation": span.operation,
                        "system": span.system,
                        "model": span.model,
                        "status": span.status,
                        "started_at": span.started_at,
                        "ended_at": span.ended_at,
                        "input_tokens": span.input_tokens,
                        "output_tokens": span.output_tokens,
                        "content_sha256": span.content_sha256,
                    }
                    for span in chunk
                ]
            )
            .on_conflict_do_nothing(constraint="uq_incident_spans_trace_span")
            .returning(IncidentSpan.id)
        )
        stored += len(result.scalars().all())
    row.spans_stored = stored
    row.spans_duplicate = export.spans_kept - stored
    session.flush()
    audit.record(
        session,
        action="traces.imported",
        actor=user,
        engagement_id=engagement_id,
        detail={
            "import_id": row.id,
            "source": row.source,
            "payload_sha256": row.payload_sha256,
            "spans_total": row.spans_total,
            "spans_kept": row.spans_kept,
            "spans_stored": row.spans_stored,
            "spans_duplicate": row.spans_duplicate,
            "spans_skipped": row.spans_skipped,
            "traces": row.traces,
        },
    )
    return row


def _to_utc(value: dt.datetime) -> dt.datetime:
    """A database timestamp as UTC. psycopg returns ``timestamptz`` in the connection's time
    zone; subtracting two same-zone values across a DST fold would be wall-clock arithmetic and
    could turn a 20-minute span into a negative one."""
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.UTC)
    return value.astimezone(dt.UTC)


def _duration_ms(started_at: dt.datetime, ended_at: dt.datetime) -> float:
    return round((ended_at - started_at).total_seconds() * 1000, 3)


def _entry(row: IncidentSpan) -> SpanEntry:
    started_at, ended_at = _to_utc(row.started_at), _to_utc(row.ended_at)
    return SpanEntry(
        span_id=row.span_id,
        parent_span_id=row.parent_span_id,
        trace_id=row.trace_id,
        name=row.name,
        operation=row.operation,
        system=row.system,
        model=row.model,
        status=row.status,
        started_at=started_at,
        ended_at=ended_at,
        duration_ms=_duration_ms(started_at, ended_at),
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        content_sha256=row.content_sha256,
        import_id=row.import_id,
    )


def trace_summaries(
    session: Session, engagement_id: str, *, limit: int | None = None
) -> list[TraceSummary]:
    """The engagement's traces, newest ``last_ended_at`` first, grouped in the database: no
    span row is loaded to count it (spec 049). ``limit`` keeps the first traces of that order."""
    rows = session.execute(
        select(
            IncidentSpan.trace_id,
            func.count().label("spans"),
            func.min(IncidentSpan.started_at).label("first_started_at"),
            func.max(IncidentSpan.ended_at).label("last_ended_at"),
            func.array_agg(func.distinct(IncidentSpan.model)).label("models"),
            func.count().filter(IncidentSpan.status == "error").label("error_spans"),
            func.sum(IncidentSpan.input_tokens).label("input_tokens"),
            func.sum(IncidentSpan.output_tokens).label("output_tokens"),
        )
        .where(IncidentSpan.engagement_id == engagement_id)
        .group_by(IncidentSpan.trace_id)
    ).all()
    summaries = [
        TraceSummary(
            trace_id=row.trace_id,
            spans=row.spans,
            first_started_at=_to_utc(row.first_started_at),
            last_ended_at=_to_utc(row.last_ended_at),
            models=sorted(m for m in (row.models or []) if m),
            error_spans=row.error_spans,
            input_tokens=row.input_tokens,
            output_tokens=row.output_tokens,
        )
        for row in rows
    ]
    summaries.sort(key=lambda s: (s.last_ended_at, s.trace_id), reverse=True)
    return summaries[:limit] if limit is not None else summaries


def _trace_id_filter(trace_id: str):
    """The filter on a trace id: a 32-hex id is read case-insensitively, any other as given.

    OTel stores trace ids lowercased, so an id pasted uppercase from an export finds the trace.
    A Langfuse id is stored as exported and is case-sensitive, but one that happens to be 32 hex
    is read case-insensitively too (spec 049), so the match is on the lowercased column there —
    the stored value is returned from the rows.
    """
    column = IncidentSpan.trace_id
    if _HEX32_ID.fullmatch(trace_id):
        return func.lower(column) == trace_id.lower()
    return column == trace_id


def trace_spans(session: Session, engagement_id: str, trace_id: str) -> list[SpanEntry] | None:
    """One trace's spans in time order, or ``None`` when this engagement has no span of it."""
    rows = session.scalars(
        select(IncidentSpan)
        .where(IncidentSpan.engagement_id == engagement_id, _trace_id_filter(trace_id))
        .order_by(IncidentSpan.started_at, IncidentSpan.span_id)
    ).all()
    if not rows:
        return None
    return [_entry(row) for row in rows]


def timeline(
    session: Session,
    engagement_id: str,
    *,
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    trace_id: str | None = None,
    limit: int = 200,
) -> tuple[list[TimelineEntry], bool]:
    """The engagement's canonical findings and imported spans in time order (spec 049).

    A finding sits at its run's end (``ended_at``, else ``started_at``, else its own
    ``created_at``). A finding comes before a span at the same instant; spans of the same instant
    sort by span id, then trace id. Each source is read in its own order up to ``limit + 1``
    rows, which is enough to return the first ``limit`` of the merge and tell whether more exist.
    """
    candidates: list[TimelineEntry] = []
    if trace_id is None:
        at_expr = func.coalesce(Run.ended_at, Run.started_at, Finding.created_at)
        finding_stmt = (
            select(
                Finding.id,
                Finding.run_id,
                Finding.rule_id,
                Finding.title,
                Finding.severity,
                Finding.status,
                at_expr.label("at"),
            )
            .join(Run, Run.id == Finding.run_id)
            .where(Finding.engagement_id == engagement_id, Finding.canonical.is_(True))
        )
        if since is not None:
            finding_stmt = finding_stmt.where(at_expr >= since)
        if until is not None:
            finding_stmt = finding_stmt.where(at_expr <= until)
        # The tie-break columns sort by code point, as the merge in Python does, whatever the
        # database's collation is.
        finding_stmt = finding_stmt.order_by(at_expr, Finding.id.collate("C")).limit(limit + 1)
        for row in session.execute(finding_stmt).all():
            candidates.append(
                TimelineEntry(
                    kind="finding",
                    at=_to_utc(row.at),
                    finding_id=row.id,
                    run_id=row.run_id,
                    rule_id=row.rule_id,
                    title=row.title,
                    severity=row.severity,
                    status=row.status,
                )
            )
    span_stmt = select(IncidentSpan).where(IncidentSpan.engagement_id == engagement_id)
    if since is not None:
        span_stmt = span_stmt.where(IncidentSpan.started_at >= since)
    if until is not None:
        span_stmt = span_stmt.where(IncidentSpan.started_at <= until)
    if trace_id is not None:
        span_stmt = span_stmt.where(_trace_id_filter(trace_id))
    span_stmt = span_stmt.order_by(
        IncidentSpan.started_at,
        IncidentSpan.span_id.collate("C"),
        IncidentSpan.trace_id.collate("C"),
    ).limit(limit + 1)
    for span_row in session.scalars(span_stmt).all():
        started_at, ended_at = _to_utc(span_row.started_at), _to_utc(span_row.ended_at)
        candidates.append(
            TimelineEntry(
                kind="span",
                at=started_at,
                trace_id=span_row.trace_id,
                span_id=span_row.span_id,
                name=span_row.name,
                operation=span_row.operation,
                model=span_row.model,
                span_status=span_row.status,
                duration_ms=_duration_ms(started_at, ended_at),
                input_tokens=span_row.input_tokens,
                output_tokens=span_row.output_tokens,
            )
        )
    candidates.sort(
        key=lambda e: (
            e.at,
            0 if e.kind == "finding" else 1,
            (e.finding_id or "") if e.kind == "finding" else (e.span_id or ""),
            "" if e.kind == "finding" else (e.trace_id or ""),
        )
    )
    truncated = len(candidates) > limit
    return candidates[:limit], truncated
