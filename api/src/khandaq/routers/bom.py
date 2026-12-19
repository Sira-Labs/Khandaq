"""Engagement AI-BOM export (spec 044): CycloneDX 1.7 JSON, audited, read-only."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from .. import bom
from ..deps import EngagementAccess, require_engagement_role

router = APIRouter(prefix="/api/engagements", tags=["bom"])

CDX_MEDIA_TYPE = "application/vnd.cyclonedx+json"


@router.get("/{engagement_id}/bom")
def get_bom(
    access: EngagementAccess = Depends(require_engagement_role()),
) -> JSONResponse:
    # Read before build_bom ends the request's transaction: that expires access.engagement.
    engagement_id = access.engagement.id
    try:
        doc = bom.build_bom(access.session, access.engagement)
    except LookupError as exc:
        # The row vanished between the access check and the snapshot: answer the 404 the route
        # promises instead of an unhandled 500.
        raise HTTPException(status_code=404, detail="engagement not found") from exc
    bom.record_export(access.session, engagement_id, doc, actor=access.user)
    access.session.commit()  # on record before it leaves; a failed audit write fails the export
    return JSONResponse(content=doc, media_type=CDX_MEDIA_TYPE)
