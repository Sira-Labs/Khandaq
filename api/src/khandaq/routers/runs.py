"""Runs and the findings inbox (spec 005).

Starting a run needs the `operator` or `owner` engagement role; reading runs and findings is open to
any member. The scope lock is applied inside the run service, so an out-of-scope request returns a
`rejected` run rather than executing anything.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select

from .. import consensus, guardrail
from ..deps import EngagementAccess, require_engagement_role
from ..findings import STATUSES
from ..models import Finding, Run, Target
from ..runs import RunError
from ..runs import create_run as create_run_service
from ..schemas import (
    FindingOut,
    GuardrailOut,
    RunCreate,
    RunOut,
    ScannerConsensusOut,
)

router = APIRouter(prefix="/api/engagements", tags=["runs"])


@router.post("/{engagement_id}/runs", response_model=RunOut, status_code=201)
def create_run(
    body: RunCreate,
    access: EngagementAccess = Depends(require_engagement_role("owner", "operator")),
) -> Run:
    try:
        return create_run_service(
            access, adapter_name=body.adapter, target_id=body.target_id, params=body.params
        )
    except RunError as e:
        raise HTTPException(e.status, e.detail) from e


@router.get("/{engagement_id}/runs", response_model=list[RunOut])
def list_runs(access: EngagementAccess = Depends(require_engagement_role())) -> list[Run]:
    rows = access.session.scalars(
        select(Run).where(Run.engagement_id == access.engagement.id).order_by(Run.created_at.desc())
    ).all()
    return list(rows)


@router.get("/{engagement_id}/runs/{run_id}", response_model=RunOut)
def get_run(run_id: str, access: EngagementAccess = Depends(require_engagement_role())) -> Run:
    run = access.session.get(Run, run_id)
    if run is None or run.engagement_id != access.engagement.id:
        raise HTTPException(404, "run not found in this engagement")
    return run


def _to_finding_out(f: Finding) -> FindingOut:
    xk = (f.body or {}).get("x-khandaq", {})
    return FindingOut(
        id=f.id,
        fingerprint=f.fingerprint,
        rule_id=f.rule_id or "",
        title=f.title,
        severity=f.severity,
        confidence=f.confidence,
        status=f.status,
        phase=xk.get("phase"),
        mappings=xk.get("mappings", []),
        evidence=xk.get("evidence", []),
        also_found_by=xk.get("also_found_by", []),
    )


@router.get("/{engagement_id}/findings", response_model=list[FindingOut])
def findings_inbox(
    severity: str | None = None,
    status: str | None = None,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> list[FindingOut]:
    """The canonical findings, newest first; optionally one severity and one triage status
    (spec 060). An unknown status is refused rather than answered with an empty inbox."""
    if status is not None and status not in STATUSES:
        raise HTTPException(422, f"status must be one of: {', '.join(STATUSES)}")
    stmt = select(Finding).where(
        Finding.engagement_id == access.engagement.id, Finding.canonical.is_(True)
    )
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status is not None:
        stmt = stmt.where(Finding.status == status)
    rows = access.session.scalars(stmt.order_by(Finding.created_at.desc())).all()
    return [_to_finding_out(f) for f in rows]


@router.get(
    "/{engagement_id}/targets/{target_id}/scanner-consensus", response_model=ScannerConsensusOut
)
def scanner_consensus(
    target_id: str,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> consensus.Consensus:
    """What both model scanners report about this target, and what only one does (spec 041).
    Read-only: it compares stored findings and changes none."""
    target = access.session.get(Target, target_id)
    if target is None or target.engagement_id != access.engagement.id:
        raise HTTPException(404, "target not found in this engagement")
    if target.type != "model_artifact":
        raise HTTPException(409, "scanners are compared on a model_artifact target only")
    return consensus.consensus(access.session, target)


@router.get("/{engagement_id}/targets/{target_id}/guardrail", response_model=GuardrailOut)
def guardrail_history(
    target_id: str,
    access: EngagementAccess = Depends(require_engagement_role()),
) -> GuardrailOut:
    """The guardrail-regression harness on this agent target: each replay's block rate and
    false-positive rate and its drift against the previous run of the same corpus (spec 045).
    Read-only: it derives rates from recorded counts and changes nothing."""
    target = access.session.get(Target, target_id)
    if target is None or target.engagement_id != access.engagement.id:
        raise HTTPException(404, "target not found in this engagement")
    if target.type != "agent":
        raise HTTPException(409, "the guardrail harness measures an agent target only")
    return GuardrailOut.model_validate(
        {"target_id": target.id, "runs": guardrail.history(access.session, target)}
    )
