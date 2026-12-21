"""Findings to detections (spec 053): a canonical finding linked to an imported span.

A detection is an analyst's record: this canonical finding of the engagement was observed in this
span of the engagement's imported traces (spec 049). It keeps the link, the member who recorded
it, when, and an optional note — never prompt or completion text (the export's text is not
stored). Both ends are kept inside the engagement by composite foreign keys; a finding links a
span once; a closed engagement takes no new detection and no removal.

This module is the logic: cleaning and validation, the two writes (record, remove) and the list.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import audit
from .ledger import lock_engagement
from .models import Engagement, Finding, IncidentDetection, IncidentSpan, User, new_id
from .traces import _HEX32_ID

MAX_NOTE_CHARS = 2000
CLOSED_MESSAGE = "a closed engagement takes no detections"


class DetectionError(ValueError):
    """A refused detection request: the message is the answer and ``status`` its HTTP code."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _clean_id(value: str, name: str) -> str:
    """A required id: blank or holding a NUL is refused (PostgreSQL refuses a NUL in a query)."""
    if "\x00" in value:
        raise DetectionError(422, f"'{name}' cannot contain a NUL")
    if not value.strip():
        raise DetectionError(422, f"'{name}' must not be blank")
    return value


def clean_note(note: str | None) -> str | None:
    """The note, trimmed; blank is stored as ``None``; over 2,000 chars or a NUL is refused."""
    if note is None:
        return None
    if "\x00" in note:
        raise DetectionError(422, "'note' cannot contain a NUL")
    cleaned = note.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_NOTE_CHARS:
        raise DetectionError(422, f"note is longer than {MAX_NOTE_CHARS} characters")
    return cleaned


def _open_engagement(session: Session, engagement_id: str) -> Engagement:
    """The engagement, reloaded under the lock that closing takes (as the trace import, spec 049):
    a close cannot commit behind a detection that read it as open."""
    lock_engagement(session, engagement_id)
    engagement = session.get(Engagement, engagement_id, populate_existing=True)
    if engagement is None:
        raise DetectionError(404, "engagement not found")
    if engagement.state == "closed":
        raise DetectionError(409, CLOSED_MESSAGE)
    return engagement


def _out_query():
    return (
        select(
            IncidentDetection,
            Finding.rule_id,
            Finding.title,
            IncidentSpan.name,
            IncidentSpan.status,
            IncidentSpan.started_at,
            IncidentSpan.model,
            User.email,
        )
        .join(
            Finding,
            (Finding.engagement_id == IncidentDetection.engagement_id)
            & (Finding.id == IncidentDetection.finding_id),
        )
        .join(
            IncidentSpan,
            (IncidentSpan.engagement_id == IncidentDetection.engagement_id)
            & (IncidentSpan.trace_id == IncidentDetection.trace_id)
            & (IncidentSpan.span_id == IncidentDetection.span_id),
        )
        .join(User, User.id == IncidentDetection.detected_by)
    )


def _out(row) -> dict[str, object]:
    detection, rule_id, title, name, status, started_at, model, email = row
    return {
        "detection_id": detection.id,
        "engagement_id": detection.engagement_id,
        "finding_id": detection.finding_id,
        "rule_id": rule_id,
        "title": title,
        "trace_id": detection.trace_id,
        "span_id": detection.span_id,
        "span_name": name,
        "span_status": status,
        "span_started_at": started_at.astimezone(dt.UTC),
        "span_model": model,
        "note": detection.note,
        "detected_by": detection.detected_by,
        "detected_by_email": email,
        "detected_at": detection.created_at.astimezone(dt.UTC),
    }


def _finding(session: Session, engagement_id: str, finding_id: str) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None or finding.engagement_id != engagement_id:
        raise DetectionError(404, "finding not found in this engagement")
    if not finding.canonical:
        raise DetectionError(
            422,
            f"a duplicate finding cannot be linked; link its canonical finding {finding.dedup_of}",
        )
    return finding


def _stored_trace(session: Session, engagement_id: str, trace_id: str) -> str:
    """The stored trace id a link names. An exact stored id wins; only when none matches exactly
    does a 32-hex id fold case (spec 049). Two stored ids that differ only by case (Langfuse keeps
    ids as exported) make the link ambiguous: 422 asking for the exact stored id."""
    exact = session.scalar(
        select(IncidentSpan.trace_id)
        .where(IncidentSpan.engagement_id == engagement_id, IncidentSpan.trace_id == trace_id)
        .limit(1)
    )
    if exact is not None:
        return exact
    if not _HEX32_ID.fullmatch(trace_id):
        raise DetectionError(404, "span not found in this engagement")
    matches = session.scalars(
        select(IncidentSpan.trace_id)
        .where(
            IncidentSpan.engagement_id == engagement_id,
            func.lower(IncidentSpan.trace_id) == trace_id.lower(),
        )
        .distinct()
    ).all()
    if not matches:
        raise DetectionError(404, "span not found in this engagement")
    if len(matches) > 1:
        raise DetectionError(422, "trace_id matches several stored traces; use the exact stored id")
    return matches[0]


def _span(session: Session, engagement_id: str, trace_id: str, span_id: str) -> IncidentSpan:
    stored = _stored_trace(session, engagement_id, trace_id)
    span = session.scalar(
        select(IncidentSpan).where(
            IncidentSpan.engagement_id == engagement_id,
            IncidentSpan.trace_id == stored,
            IncidentSpan.span_id == span_id,
        )
    )
    if span is None:
        raise DetectionError(404, "span not found in this engagement")
    return span


def record(
    session: Session,
    engagement_id: str,
    actor: User,
    *,
    finding_id: str,
    trace_id: str,
    span_id: str,
    note: str | None = None,
) -> dict[str, object]:
    """Record a detection of a canonical finding on a span of this engagement (spec 053).

    The engagement is read under the lock that closing takes; the finding must be canonical and
    the span stored in this engagement (an exact trace id wins; a 32-hex id folds case when no
    stored id matches exactly, and the stored id is recorded). One finding links a span once — a
    second link is 409. One ``detection.recorded`` audit entry with the four ids and never the
    note; it commits.
    """
    finding_id = _clean_id(finding_id, "finding_id")
    trace_id = _clean_id(trace_id, "trace_id")
    span_id = _clean_id(span_id, "span_id")
    cleaned_note = clean_note(note)
    _open_engagement(session, engagement_id)
    _finding(session, engagement_id, finding_id)
    span = _span(session, engagement_id, trace_id, span_id)
    existing = session.scalar(
        select(IncidentDetection.id).where(
            IncidentDetection.engagement_id == engagement_id,
            IncidentDetection.finding_id == finding_id,
            IncidentDetection.trace_id == span.trace_id,
            IncidentDetection.span_id == span.span_id,
        )
    )
    if existing is not None:
        raise DetectionError(409, "this finding is already linked to that span")
    row = IncidentDetection(
        id=new_id("det"),
        engagement_id=engagement_id,
        finding_id=finding_id,
        trace_id=span.trace_id,
        span_id=span.span_id,
        note=cleaned_note,
        detected_by=actor.id,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        # A concurrent insert of the same link won the unique constraint's race.
        session.rollback()
        raise DetectionError(409, "this finding is already linked to that span") from None
    audit.record(
        session,
        action="detection.recorded",
        actor=actor,
        engagement_id=engagement_id,
        detail={
            "detection_id": row.id,
            "finding_id": row.finding_id,
            "trace_id": row.trace_id,
            "span_id": row.span_id,
        },
    )
    detection_id = row.id
    # Read the joined answer while the transaction still holds the row, before the commit gives
    # up the lock: a concurrent removal after the commit cannot turn the answer into a 500.
    result = session.execute(_out_query().where(IncidentDetection.id == detection_id)).one()
    out = _out(result)
    session.commit()
    return out


def list_detections(
    session: Session,
    engagement_id: str,
    *,
    finding_id: str | None = None,
    limit: int = 200,
) -> list[dict[str, object]]:
    """The engagement's recorded detections, newest first, at most ``limit`` rows (spec 053)."""
    stmt = _out_query().where(IncidentDetection.engagement_id == engagement_id)
    if finding_id is not None:
        if "\x00" in finding_id:
            raise DetectionError(422, "'finding_id' cannot contain a NUL")
        if not finding_id.strip():
            raise DetectionError(422, "'finding_id' must not be blank")
        stmt = stmt.where(IncidentDetection.finding_id == finding_id)
    stmt = stmt.order_by(IncidentDetection.created_at.desc(), IncidentDetection.id.desc()).limit(
        limit
    )
    return [_out(row) for row in session.execute(stmt)]


def remove(session: Session, engagement_id: str, actor: User, detection_id: str) -> None:
    """Remove a recorded detection of this engagement and audit it (spec 053); 404 when absent."""
    if "\x00" in detection_id:
        raise DetectionError(404, "detection not found in this engagement")
    _open_engagement(session, engagement_id)
    row = session.scalar(
        select(IncidentDetection).where(
            IncidentDetection.engagement_id == engagement_id,
            IncidentDetection.id == detection_id,
        )
    )
    if row is None:
        raise DetectionError(404, "detection not found in this engagement")
    detail = {
        "detection_id": row.id,
        "finding_id": row.finding_id,
        "trace_id": row.trace_id,
        "span_id": row.span_id,
    }
    session.delete(row)
    audit.record(
        session,
        action="detection.removed",
        actor=actor,
        engagement_id=engagement_id,
        detail=detail,
    )
    session.commit()
