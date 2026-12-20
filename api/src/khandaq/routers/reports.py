"""Engagement report endpoints (specs 011, 013 and 051). Any engagement member may read and verify.

Exports (JSON and HTML, optionally filtered to one framework) are audited with the ledger pin they
issued; re-verification, the Navigator layer and the framework coverage only read.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, Response

from .. import reports
from ..deps import EngagementAccess, require_engagement_role
from ..schemas import ReportPin

router = APIRouter(prefix="/api/engagements", tags=["reports"])

_FRAMEWORK = Query(
    None,
    description="Only the findings mapped into this framework (spec 051): any framework the "
    "mapping table in effect or a finding of the engagement names.",
)


def _export(access: EngagementAccess, fmt: str, framework: str | None) -> dict:
    try:
        report = reports.build_report(access.session, access.engagement, framework=framework)
    except reports.ReportFilterError as exc:
        raise HTTPException(422, str(exc)) from None
    reports.record_export(access.session, report, fmt=fmt, actor=access.user)
    access.session.commit()  # on record before it leaves; a failed audit write fails the export
    return report


@router.get("/{engagement_id}/report")
def get_report(
    framework: str | None = _FRAMEWORK,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> dict:
    return _export(access, "json", framework)


@router.get("/{engagement_id}/report.html", response_class=HTMLResponse)
def get_report_html(
    framework: str | None = _FRAMEWORK,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> HTMLResponse:
    return HTMLResponse(reports.render_html(_export(access, "html", framework)))


@router.post("/{engagement_id}/report/verify")
def post_report_verify(
    pin: ReportPin, access: EngagementAccess = Depends(require_engagement_role())
) -> dict:
    return reports.verify_pin(access.session, access.engagement, pin.root, pin.count)


@router.get("/{engagement_id}/report/navigator")
def get_navigator(access: EngagementAccess = Depends(require_engagement_role())) -> dict:
    return reports.navigator_layer(access.session, access.engagement)


@router.get("/{engagement_id}/report/frameworks")
def get_frameworks(access: EngagementAccess = Depends(require_engagement_role())) -> dict:
    return reports.framework_coverage(access.session, access.engagement)


@router.get("/{engagement_id}/report/frameworks.csv")
def get_frameworks_csv(access: EngagementAccess = Depends(require_engagement_role())) -> Response:
    coverage = reports.framework_coverage(access.session, access.engagement)
    filename = f"khandaq-frameworks-{coverage['engagement_id']}.csv"
    return Response(
        content=reports.render_frameworks_csv(coverage),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
