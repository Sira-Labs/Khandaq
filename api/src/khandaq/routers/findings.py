"""Finding triage (spec 060).

Setting a finding's status needs the `analyst` or `owner` engagement role (doc 04); reading the
inbox stays with the runs router and is open to any member. A closed engagement takes no triage.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from .. import findings
from ..deps import EngagementAccess, require_engagement_role
from ..schemas import FindingOut, FindingTriage
from .runs import _to_finding_out

router = APIRouter(prefix="/api/engagements", tags=["findings"])


@router.patch("/{engagement_id}/findings/{finding_id}", response_model=FindingOut)
def triage_finding(
    finding_id: str,
    body: FindingTriage,
    access: EngagementAccess = Depends(require_engagement_role("owner", "analyst")),
) -> FindingOut:
    """Set a canonical finding's status. The change and its audit entry commit together."""
    try:
        finding = findings.triage(
            access.session,
            access.engagement.id,
            access.user,
            finding_id=finding_id,
            status=body.status,
            note=body.note,
        )
    except findings.TriageError as exc:
        access.session.rollback()
        raise HTTPException(exc.status, str(exc)) from None
    out = _to_finding_out(finding)  # read before the commit expires the row
    access.session.commit()
    return out
