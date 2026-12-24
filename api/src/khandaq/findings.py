"""Finding triage: an analyst sets a canonical finding's status (spec 060).

The status is the analyst's judgement about a finding, not something a run produced: only the
`status` column changes, never the finding's body, fingerprint, severity or `canonical` flag.
Every change is written to the audit log, with the status before and after, in the caller's
transaction.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .ledger import lock_engagement
from .models import Engagement, Finding, User

#: The statuses a finding can have, in the order it usually moves through them. They are the
#: values the `ck_findings_status` constraint admits (spec 001) and the AI-BOM maps (spec 044).
STATUSES: tuple[str, ...] = ("open", "triaged", "accepted_risk", "fixed", "false_positive")
TRIAGE_ACTION = "finding.triaged"
NOTE_MAX = 500


class TriageError(Exception):
    """A triage the API refuses, with the HTTP status it answers."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def clean_note(note: str | None) -> str | None:
    """The reason given for a change: trimmed, absent when blank. Raises ``ValueError``, with a
    message that never repeats the note, for one the audit log cannot hold."""
    if note is None:
        return None
    note = note.strip()
    if not note:
        return None
    # Postgres takes neither in a JSONB string; an unpaired surrogate also cannot be encoded
    # into a response, so the refusal never repeats the note.
    if "\x00" in note or any("\ud800" <= ch <= "\udfff" for ch in note):
        raise ValueError("the note must not contain a NUL character or an unpaired surrogate")
    if len(note) > NOTE_MAX:
        raise ValueError(f"the note is at most {NOTE_MAX} characters")
    return note


def triage(
    session: Session,
    engagement_id: str,
    actor: User,
    *,
    finding_id: str,
    status: str,
    note: str | None = None,
) -> Finding:
    """Set ``finding_id``'s status and audit the change. Commits nothing: the caller does.

    Taken under the engagement's advisory lock, the one a run takes while it stores its findings
    and the one closing takes (``ledger.lock_engagement``): a triage is ordered against a close,
    against a run that merges into the same finding and against a second triage, so the audit
    entry's ``before`` is the status really replaced. No row lock on the engagement: a run
    inserting a finding needs a key-share lock on that row, and holding it here while waiting
    for a finding the run holds would deadlock the two (PR #135 review).
    """
    if status not in STATUSES:
        raise TriageError(422, f"status must be one of: {', '.join(STATUSES)}")
    try:
        note = clean_note(note)
    except ValueError as exc:
        raise TriageError(422, str(exc)) from None
    lock_engagement(session, engagement_id)
    engagement = session.get(Engagement, engagement_id, populate_existing=True)
    if engagement is None:
        raise TriageError(404, "engagement not found")
    if engagement.state == "closed":
        raise TriageError(409, "the engagement is closed: its findings take no new status")
    finding = session.execute(
        select(Finding)
        .where(Finding.id == finding_id, Finding.engagement_id == engagement_id)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if finding is None:
        raise TriageError(404, "finding not found in this engagement")
    if not finding.canonical:
        raise TriageError(
            409, f"this finding is a duplicate: triage its canonical finding {finding.dedup_of}"
        )
    before = finding.status
    if before == status:
        return finding  # nothing changes, so nothing is audited
    finding.status = status
    detail: dict[str, str] = {"finding_id": finding.id, "before": before, "after": status}
    if note is not None:
        detail["note"] = note
    audit.record(
        session, action=TRIAGE_ACTION, actor=actor, engagement_id=engagement_id, detail=detail
    )
    return finding
