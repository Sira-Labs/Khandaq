"""The engagement's AI-BOM (spec 044): a CycloneDX 1.7 ML-BOM from stored state.

One component per ``model_artifact`` and ``dataset`` target, the SHA-256 of the content Khandaq
actually holds (never a declared digest alone), the tools that ran with the versions their runs
recorded, and every canonical finding attached to the component it was raised against. Nothing
is scanned, fetched or recomputed; the export reads and writes one audit entry.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import __version__, artefacts, audit
from .models import Engagement, Finding, Run, Target, TargetArtefact, User

SPEC_VERSION = "1.7"
EXPORT_ACTION = "bom.exported"
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
_ANALYSIS_STATE = {
    "open": "in_triage",
    "triaged": "in_triage",
    "accepted_risk": "in_triage",
    "fixed": "resolved",
    "false_positive": "false_positive",
}
_COMPONENT_TYPES = {"model_artifact": "machine-learning-model", "dataset": "data"}
#: An RFC 3986 scheme: a letter, then letters, digits, `+`, `-` or `.`.
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*")
#: What Python's `urlsplit` strips around a URL (C0 controls and space) and removes inside it
#: (tab, CR, LF). The same normalisation runs before a location is classified, so a leading
#: space or a tab in the scheme cannot hide a `scheme://user:password@host` location from the
#: host-form branch (review of #114).
_URL_EDGE = "".join(chr(code) for code in range(0x21))
_URL_BREAKS = {ord("\t"): None, ord("\n"): None, ord("\r"): None}


@dataclass(frozen=True)
class EngagementInfo:
    """The engagement's own fields, read before the snapshot ends the request's transaction."""

    id: str
    name: str
    state: str
    client: str | None
    authorisation_ref: str | None


def _properties(values: Mapping[str, str | None]) -> list[dict[str, str]]:
    """CycloneDX properties: name/value string pairs, sorted by name, unset values left out."""
    return [{"name": name, "value": value} for name, value in sorted(values.items()) if value]


def _timestamp(now: dt.datetime) -> str:
    """The document's timestamp: UTC, second precision, as CycloneDX writes it."""
    return now.astimezone(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _instant(now: dt.datetime) -> str:
    """The export instant for the serial seed: the full value, subsecond precision included, so
    two exports in the same second are still two documents."""
    return now.astimezone(dt.UTC).isoformat()


def _tool_label(adapter: str, version: str | None) -> str:
    return f"{adapter}@{version}" if version else adapter


def _has_host_form(location: str) -> bool:
    """Whether a location is written as a URL with a host: ``//host/...`` or ``scheme://...``.

    RFC 3986 makes the ``//`` right after the scheme the authority marker. A ``://`` anywhere
    else in the string does not: a plain location can carry one in its query
    (``user:secret@host/p?next=https://example.test``), and ``urlsplit`` would then read the
    userinfo as the scheme and keep the password (review of #114)."""
    if location.startswith("//"):
        return True
    scheme, sep, rest = location.partition(":")
    return bool(sep) and rest.startswith("//") and _SCHEME.fullmatch(scheme) is not None


def _public_location(location: str) -> str | None:
    """A location without userinfo, query or fragment: the document leaves the system, so a
    credential or a presigned URL's signature must not travel with it. A location with a host
    (``https://host/p``, ``//host/p``) keeps the host and path; a plain location (a path, no
    scheme or host) keeps its path, without a ``user[:password]@`` prefix, query or fragment.
    ``None`` when the string does not parse as a URL (a non-numeric or out-of-range port, an
    unbalanced IPv6 bracket): the location is left out rather than repeated raw or failing the
    whole export. A secret inside a path segment cannot be told from a name and is not
    detected (spec 044: target locations carry no credentials in their path)."""
    location = location.strip(_URL_EDGE).translate(_URL_BREAKS)
    if not _has_host_form(location):
        # A plain location: no scheme, no host. `urlsplit` would take "user:secret@host/path"
        # for the scheme "user"; its first segment can still carry userinfo, so drop it.
        rest, _hash, _fragment = location.partition("#")
        path, _question, _query = rest.partition("?")
        head, sep, tail = path.partition("/")
        if "@" in head:
            path = head.rsplit("@", 1)[1] + sep + tail
        return path
    try:
        parts = urlsplit(location)
        # `port` and `hostname` are validated lazily; touching them here keeps a malformed
        # location out even when it has no userinfo, query or fragment for the fast path below.
        port = parts.port
        hostname = parts.hostname
        if not parts.netloc:
            # e.g. file:///srv/m.bin: no host; the scheme and path stay, nothing else does.
            return urlunsplit((parts.scheme, "", parts.path, "", ""))
        if not (parts.username or parts.password or parts.query or parts.fragment):
            return location
        host = hostname or ""
        if ":" in host:
            host = f"[{host}]"
        if port is not None:
            host = f"{host}:{port}"
        return urlunsplit(parts._replace(netloc=host, query="", fragment=""))
    except ValueError:
        return None


def _component(target: Target, artefact: TargetArtefact | None, scanned: set[str]) -> dict:
    spec = target.spec or {}
    props: dict[str, str | None] = {
        "khandaq:target_id": target.id,
        "khandaq:target_type": target.type,
        "khandaq:content_stored": "true" if artefact is not None else "false",
    }
    declared = spec.get("digest")
    if isinstance(declared, str) and declared:
        props["khandaq:declared_digest"] = declared
    location = spec.get("location")
    if isinstance(location, str) and location:
        public = _public_location(location)
        if public is not None:
            props["khandaq:location"] = public
    if artefact is not None:
        props["khandaq:content_bytes"] = str(artefact.bytes)
    if scanned:
        props["khandaq:scanned_by"] = ", ".join(sorted(scanned))
    component: dict[str, Any] = {
        "type": _COMPONENT_TYPES[target.type],
        "bom-ref": f"target:{target.id}",
        "name": target.id,
    }
    # Only content Khandaq holds has a hash: its sha256 is the digest checked at intake (spec 034).
    if artefact is not None and isinstance(artefact.sha256, str):
        component["hashes"] = [
            {"alg": "SHA-256", "content": artefact.sha256.removeprefix("sha256:")}
        ]
    component["properties"] = _properties(props)
    return component


def _vulnerability(finding: Finding, ref: str) -> dict:
    xk = (finding.body or {}).get("x-khandaq")
    if not isinstance(xk, dict):
        xk = {}
    mapped = xk.get("mappings")
    mappings = sorted(
        f"{m['framework']}:{m['id']}"
        for m in (mapped if isinstance(mapped, list) else [])
        if isinstance(m, dict)
        and isinstance(m.get("framework"), str)
        and isinstance(m.get("id"), str)
    )
    also_raw = xk.get("also_found_by")
    also = sorted(
        {
            str(tool)
            for tool in (also_raw if isinstance(also_raw, list) else [])
            if isinstance(tool, str)
        }
    )
    props: dict[str, str | None] = {
        "khandaq:finding_id": finding.id,
        "khandaq:finding_status": finding.status,
        "khandaq:confidence": finding.confidence,
        "khandaq:rule_id": finding.rule_id,
        "khandaq:mappings": ", ".join(mappings) or None,
        "khandaq:also_found_by": ", ".join(also) or None,
    }
    return {
        "bom-ref": f"finding:{finding.id}",
        "id": finding.rule_id or finding.id,
        "source": {"name": "khandaq"},
        "description": finding.title or finding.rule_id or finding.id,
        "ratings": [{"severity": finding.severity}],
        "analysis": {"state": _ANALYSIS_STATE[finding.status]},
        "affects": [{"ref": ref}],
        "properties": _properties(props),
    }


def assemble_bom(
    *,
    engagement: Engagement | EngagementInfo,
    targets: Sequence[Target],
    artefacts: Mapping[str, TargetArtefact],
    runs: Sequence[Run],
    findings: Sequence[Finding],
    now: dt.datetime,
) -> dict[str, Any]:
    """The CycloneDX 1.7 document for one engagement from the rows given (pure; no I/O)."""
    timestamp = _timestamp(now)
    engagement_ref = f"engagement:{engagement.id}"

    tools: set[tuple[str, str | None]] = set()
    run_target: dict[str, str | None] = {}
    scanned: dict[str, set[str]] = {}
    for run in runs:
        run_target[run.id] = run.target_id
        if run.state != "succeeded":
            continue  # a failed run examined nothing the BOM reports
        tools.add((run.adapter, run.adapter_version))
        if run.target_id:
            scanned.setdefault(run.target_id, set()).add(
                _tool_label(run.adapter, run.adapter_version)
            )

    tool_components: list[dict[str, str]] = [
        {"type": "application", "name": "khandaq", "version": __version__}
    ]
    for adapter, version in sorted(tools, key=lambda item: (item[0], item[1] or "")):
        entry = {"type": "application", "name": f"khandaq-adapter-{adapter}"}
        if version:
            entry["version"] = version
        tool_components.append(entry)

    components: list[dict] = []
    for target in sorted(
        (t for t in targets if t.type in _COMPONENT_TYPES),
        key=lambda t: (t.created_at or dt.datetime.min.replace(tzinfo=dt.UTC), t.id),
    ):
        components.append(
            _component(target, artefacts.get(target.id), scanned.get(target.id, set()))
        )
    component_refs = {c["bom-ref"] for c in components}

    vulnerabilities: list[dict] = []
    for finding in sorted(
        (f for f in findings if f.canonical),
        key=lambda f: (_SEVERITY_RANK.get(f.severity, len(SEVERITY_ORDER)), f.id),
    ):
        target_id = run_target.get(finding.run_id)
        ref = (
            f"target:{target_id}"
            if target_id and f"target:{target_id}" in component_refs
            else engagement_ref
        )
        vulnerabilities.append(_vulnerability(finding, ref))

    root_props: dict[str, str | None] = {
        "khandaq:engagement_id": engagement.id,
        "khandaq:engagement_state": engagement.state,
        "khandaq:client": engagement.client,
        "khandaq:authorisation_ref": engagement.authorisation_ref,
    }
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"khandaq:bom:{engagement.id}:{_instant(now)}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": tool_components},
            "component": {
                "type": "application",
                "bom-ref": engagement_ref,
                "name": engagement.name,
                "properties": _properties(root_props),
            },
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


@contextmanager
def _snapshot(session: Session) -> Iterator[Session]:
    """A read-only session whose reads all see one state of the database (as spec 043).

    The request's transaction is ended first, handing its connection back, so an export never
    holds two pooled connections at once; what the request had pending is committed.
    """
    session.commit()
    with session.get_bind().engine.connect() as conn:
        conn = conn.execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True)
        with Session(bind=conn) as snap:
            yield snap


def build_bom(session: Session, engagement: Engagement) -> dict[str, Any]:
    """Read the engagement's state from one snapshot and assemble its AI-BOM."""
    # Only the id is taken from the caller's object: ending the request's transaction below
    # would expire it, and the engagement's own fields are read inside the snapshot so the
    # root metadata and the inventory are one state.
    engagement_id = engagement.id
    with _snapshot(session) as snap:
        row = snap.get(Engagement, engagement_id)
        if row is None:
            raise LookupError("engagement not found in snapshot")
        info = EngagementInfo(
            id=row.id,
            name=row.name,
            state=row.state,
            client=row.client,
            authorisation_ref=row.authorisation_ref,
        )
        targets = list(
            snap.scalars(
                select(Target)
                .where(
                    Target.engagement_id == info.id,
                    Target.type.in_(tuple(_COMPONENT_TYPES)),
                )
                .order_by(Target.created_at, Target.id)
            ).all()
        )
        stored = artefacts.by_target(snap, info.id)
        runs = list(snap.scalars(select(Run).where(Run.engagement_id == info.id)).all())
        findings = list(
            snap.scalars(
                select(Finding).where(Finding.engagement_id == info.id, Finding.canonical.is_(True))
            ).all()
        )
        return assemble_bom(
            engagement=info,
            targets=targets,
            artefacts=stored,
            runs=runs,
            findings=findings,
            now=dt.datetime.now(dt.UTC),
        )


def record_export(
    session: Session, engagement_id: str, doc: dict[str, Any], *, actor: User
) -> None:
    """Audit the export with its counts. The caller commits before responding."""
    audit.record(
        session,
        action=EXPORT_ACTION,
        actor=actor,
        engagement_id=engagement_id,
        detail={
            "spec_version": doc["specVersion"],
            "components": len(doc["components"]),
            "vulnerabilities": len(doc["vulnerabilities"]),
        },
    )
