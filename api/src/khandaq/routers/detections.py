"""Detections: canonical findings linked to imported spans (spec 053).

Recording and removing needs the `operator` or `owner` engagement role; listing is open to any
member. A closed engagement takes no new detection and no removal (409); reading stays open.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from .. import detections
from ..deps import EngagementAccess, require_engagement_role
from ..schemas import DetectionIn, DetectionOut

router = APIRouter(prefix="/api/engagements", tags=["detections"])


@router.post("/{engagement_id}/detections", response_model=DetectionOut, status_code=201)
def record_detection(
    body: DetectionIn,
    access: EngagementAccess = Depends(require_engagement_role("owner", "operator")),
) -> DetectionOut:
    """Record that a canonical finding was observed in a span of the imported traces."""
    try:
        out = detections.record(
            access.session,
            access.engagement.id,
            access.user,
            finding_id=body.finding_id,
            trace_id=body.trace_id,
            span_id=body.span_id,
            note=body.note,
        )
    except detections.DetectionError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return DetectionOut.model_validate(out)


@router.get("/{engagement_id}/detections", response_model=list[DetectionOut])
def list_detections(
    finding_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    access: EngagementAccess = Depends(require_engagement_role()),
) -> list[DetectionOut]:
    """The engagement's recorded detections, newest first, optionally of one finding."""
    try:
        rows = detections.list_detections(
            access.session, access.engagement.id, finding_id=finding_id, limit=limit
        )
    except detections.DetectionError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return [DetectionOut.model_validate(row) for row in rows]


@router.delete("/{engagement_id}/detections/{detection_id}", status_code=204)
def remove_detection(
    detection_id: str,
    access: EngagementAccess = Depends(require_engagement_role("owner", "operator")),
) -> None:
    """Remove a recorded detection of this engagement."""
    try:
        detections.remove(access.session, access.engagement.id, access.user, detection_id)
    except detections.DetectionError as exc:
        raise HTTPException(exc.status, str(exc)) from None
