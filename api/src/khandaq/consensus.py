"""What both model scanners report about a stored model, and what only one does (spec 041).

A read-only view over stored findings. Two scanners (ModelScan, ModelAudit) read the same
content; a finding of either that is about an import carries a ``subject`` (the member and the
imported name, by digest). This compares the latest succeeded run of each scanner on one
``model_artifact`` target. Nothing is merged or changed: fingerprints, canonical findings and
their triage state stay as they are.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from .adapters import all_manifests
from .models import Finding, Run, Target

SUBJECT_KIND = "unsafe-import"
SCANNER_PHASE = "08-supply-chain"
_HEX = re.compile(r"[0-9a-f]{64}")


def scanners() -> list[str]:
    """The registered scanners of a stored model: offline adapters of the supply-chain phase
    that are handed the model and nothing else."""
    return [
        m.name
        for m in all_manifests()
        if m.offline and m.inputs == ("model",) and SCANNER_PHASE in m.phases
    ]


@dataclass
class ScannerRun:
    adapter: str
    run_id: str | None = None
    adapter_version: str | None = None
    ended_at: dt.datetime | None = None


@dataclass
class Subject:
    member: str
    name: str
    reported_by: dict[str, dict[str, str]] = field(default_factory=dict)
    agreement: str = "unconfirmed"


@dataclass
class Consensus:
    target_id: str
    scanners: list[ScannerRun]
    complete: bool
    subjects: list[Subject]
    not_comparable: list[dict[str, str | None]]
    summary: dict


def _latest_succeeded(session: Session, target: Target, adapter: str) -> Run | None:
    return session.scalars(
        select(Run)
        .where(
            Run.engagement_id == target.engagement_id,
            Run.target_id == target.id,
            Run.adapter == adapter,
            Run.state == "succeeded",
        )
        .order_by(Run.ended_at.desc().nulls_last(), Run.created_at.desc(), Run.id.desc())
        .limit(1)
    ).first()


def subject_key(body: dict) -> tuple[str, str] | None:
    """The finding's subject as stored by the adapter, or ``None`` when it has none or one that
    is not of the agreed form. The digests decide; shown names are never compared."""
    subject = (body.get("x-khandaq") or {}).get("subject")
    if not isinstance(subject, dict) or subject.get("kind") != SUBJECT_KIND:
        return None
    member, name = subject.get("member_sha256"), subject.get("name_sha256")
    if not isinstance(member, str) or not isinstance(name, str):
        return None
    if not _HEX.fullmatch(member) or not _HEX.fullmatch(name):
        return None
    return member, name


def _shown(body: dict) -> tuple[str, str]:
    """The member and the name as the finding shows them (cleaned and cut by the adapter)."""
    locations = body.get("locations") or [{}]
    first = locations[0] if isinstance(locations[0], dict) else {}
    physical = (first.get("physicalLocation") or {}).get("artifactLocation") or {}
    logical = (first.get("logicalLocations") or [{}])[0]
    return str(physical.get("uri") or ""), str(logical.get("fullyQualifiedName") or "")


def consensus(session: Session, target: Target) -> Consensus:
    """Compare the latest succeeded run of every scanner on ``target`` (spec 041)."""
    names = scanners()
    runs = {name: _latest_succeeded(session, target, name) for name in names}
    complete = all(run is not None for run in runs.values())

    subjects: dict[tuple[str, str], Subject] = {}
    not_comparable: list[dict[str, str | None]] = []
    for name in names:
        run = runs[name]
        if run is None:
            continue
        rows = session.scalars(
            select(Finding)
            .where(Finding.engagement_id == target.engagement_id, Finding.run_id == run.id)
            .order_by(Finding.created_at, Finding.id)
        ).all()
        for row in rows:
            # The canonical finding is the one the inbox shows and the analyst triages.
            finding_id = row.dedup_of or row.id
            key = subject_key(row.body or {})
            if key is None:
                not_comparable.append(
                    {
                        "adapter": name,
                        "finding_id": finding_id,
                        "rule_id": row.rule_id,
                        "severity": row.severity,
                        "title": row.title,
                    }
                )
                continue
            member, shown_name = _shown(row.body or {})
            entry = subjects.setdefault(key, Subject(member=member, name=shown_name))
            entry.reported_by.setdefault(name, {"finding_id": finding_id, "severity": row.severity})

    only = dict.fromkeys(names, 0)
    agreed = 0
    for entry in subjects.values():
        if not complete:
            entry.agreement = "unconfirmed"  # the other scanner's silence means nothing yet
        elif len(entry.reported_by) == len(names):
            entry.agreement = "all"
            agreed += 1
        else:
            entry.agreement = "only"
            for name in entry.reported_by:
                only[name] += 1
    ordered = sorted(subjects.values(), key=lambda s: (s.agreement, s.member, s.name))
    summary = {
        "agreed": agreed,
        "only": only,
        "not_comparable": {
            name: sum(1 for item in not_comparable if item["adapter"] == name) for name in names
        },
    }
    return Consensus(
        target_id=target.id,
        scanners=[
            ScannerRun(
                adapter=name,
                run_id=run.id if run else None,
                adapter_version=run.adapter_version if run else None,
                ended_at=run.ended_at if run else None,
            )
            for name, run in runs.items()
        ],
        complete=complete,
        subjects=ordered,
        not_comparable=not_comparable,
        summary=summary,
    )
