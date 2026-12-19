"""Engagement report builder (specs 011, 013, 043 and 047).

Assembles canonical findings into a management summary + technical report, pins the evidence-ledger
root and the entry count it covers (ADR-0007), and produces a MITRE ATLAS Navigator layer via the
Rust core. Offers JSON and a self-contained HTML rendering (finding text is untrusted, so it is
escaped). Every export is audited with the pin it issued, and a pin taken from an exported report
can be re-verified against the current chain. For stored models it carries the comparison of
the model scanners as the API answers it (spec 043), and for agent targets the guardrail-regression
harness as the API answers it (spec 047): the report derives no verdict of its own.
"""

from __future__ import annotations

import datetime as dt
import html
import json
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager

import khandaq_core as kc
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit, consensus, guardrail
from . import ledger as ledger_svc
from .mapping_overlay import table_in_effect
from .models import AuditLog, Engagement, Finding, Target, User
from .schemas import GuardrailOut, ScannerConsensusOut

EXPORT_ACTION = "report.exported"

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _canonical_findings(session: Session, engagement_id: str) -> list[Finding]:
    return list(
        session.scalars(
            select(Finding)
            .where(Finding.engagement_id == engagement_id, Finding.canonical.is_(True))
            .order_by(Finding.created_at.desc())
        ).all()
    )


@contextmanager
def _snapshot(session: Session) -> Iterator[Session]:
    """A read-only session whose reads all see one state of the database (spec 043).

    The request's session reads committed data statement by statement, so a run finishing
    between two reads would show in one part of the report and not in the other. The request's
    transaction is ended first, which hands its connection back: an export never holds two
    pooled connections at once, so concurrent exports cannot starve the pool (PR #113 review).
    What the request had pending is committed, as it would be when the export is recorded."""
    session.commit()
    with session.get_bind().engine.connect() as conn:
        conn = conn.execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True)
        with Session(bind=conn) as snap:
            yield snap


def build_report(session: Session, engagement: Engagement) -> dict:
    # Read while loaded: ending the request's transaction below expires the object, and loading
    # it again inside the snapshot would take a second connection.
    engagement_id = engagement.id
    about = {
        "id": engagement_id,
        "name": engagement.name,
        "client": engagement.client,
        "state": engagement.state,
        "authorisation_ref": engagement.authorisation_ref,
    }
    # Findings and comparison from one snapshot: every finding the comparison names is in the
    # findings list, and a run that finishes meanwhile is in both or in neither.
    with _snapshot(session) as snap:
        findings = _canonical_findings(snap, engagement_id)
        comparison = _scanner_consensus(snap, engagement_id)
        harness = _guardrail_history(snap, engagement_id)
        body = _assemble(findings, comparison, harness)
    # The pin is read as before, on the request's session, now that the snapshot is closed.
    chain = ledger_svc.chain_status(session, engagement_id)  # root + verify from one read
    return {
        "engagement": about,
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        # Root and count come from the same read, so the pin never mixes two chain states.
        "evidence": {"root": chain["root"], "count": chain["count"], "verify": chain["verify"]},
        **body,
    }


def _assemble(findings: list[Finding], comparison: list[dict], harness: list[dict]) -> dict:
    by_severity: Counter[str] = Counter(f.severity for f in findings)
    by_framework: Counter[str] = Counter()
    finding_views = []
    for f in findings:
        xk = (f.body or {}).get("x-khandaq", {})
        mappings = xk.get("mappings", [])
        for m in mappings:
            by_framework[f"{m['framework']}:{m['id']}"] += 1
        finding_views.append(
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "phase": xk.get("phase"),
                "mappings": mappings,
                "evidence": xk.get("evidence", []),
                "also_found_by": xk.get("also_found_by", []),
            }
        )

    return {
        "summary": {
            "total": len(findings),
            "by_severity": {s: by_severity.get(s, 0) for s in _SEV_ORDER if by_severity.get(s)},
            "by_framework": dict(sorted(by_framework.items())),
        },
        "findings": finding_views,
        # The table versions the framework ids refer to (spec 020).
        "mapping_tables": _mapping_tables(findings),
        "scanner_consensus": comparison,
        "guardrail": harness,
    }


def _scanner_consensus(session: Session, engagement_id: str) -> list[dict]:
    """The comparison of the model scanners for every stored model of the engagement, exactly as
    the API answers it per target (spec 041), plus the model's digest. A model no scanner ran on
    is listed too: left out, it would read as "nothing found"."""
    models = session.scalars(
        select(Target)
        .where(Target.engagement_id == engagement_id, Target.type == "model_artifact")
        .order_by(Target.created_at, Target.id)
    ).all()
    entries = []
    for target in models:
        answer = ScannerConsensusOut.model_validate(consensus.consensus(session, target))
        digest = (target.spec or {}).get("digest")
        entries.append(
            {
                "digest": digest if isinstance(digest, str) else None,
                **answer.model_dump(mode="json"),
            }
        )
    return entries


def _guardrail_history(session: Session, engagement_id: str) -> list[dict]:
    """The guardrail-regression harness for every agent target of the engagement, exactly as the
    API answers it per target (spec 045), plus the target's url and model (spec 047). An agent
    target no replay succeeded on is listed too: left out, it would read as "tested and fine"."""
    agents = session.scalars(
        select(Target)
        .where(Target.engagement_id == engagement_id, Target.type == "agent")
        .order_by(Target.created_at, Target.id)
    ).all()
    entries = []
    for target in agents:
        spec = target.spec or {}
        url = spec.get("url") or spec.get("base_url")
        model = spec.get("model")
        answer = GuardrailOut.model_validate(
            {"target_id": target.id, "runs": guardrail.history(session, target)}
        )
        entries.append(
            {
                "url": url if isinstance(url, str) else None,
                "model": model if isinstance(model, str) else None,
                **answer.model_dump(mode="json"),
            }
        )
    return entries


def _mapping_tables(findings: list[Finding]) -> dict:
    """The table in effect now, and the tables recorded on the findings themselves (PR #38
    review): a restart under another overlay must not change what a report says produced the ids
    it lists. Findings stored before provenance was recorded are counted, not guessed."""
    now = table_in_effect()
    recorded: dict[str, tuple[dict, int]] = {}
    unrecorded = 0
    for f in findings:
        mapped_with = ((f.body or {}).get("x-khandaq") or {}).get("mapping_table")
        if not isinstance(mapped_with, dict):
            unrecorded += 1
            continue
        key = json.dumps(mapped_with, sort_keys=True)
        prev = recorded.get(key, (mapped_with, 0))
        recorded[key] = (prev[0], prev[1] + 1)
    return {
        **now,
        "recorded": [
            {**table, "findings": n}
            for table, n in sorted(recorded.values(), key=lambda item: -item[1])
        ],
        "unrecorded": unrecorded,
    }


def record_export(session: Session, report: dict, *, fmt: str, actor: User) -> None:
    """Audit an export with the pin it issued (doc 04 lists report export as audited). Caller
    commits before responding, so every report this instance hands out is on record."""
    ev = report["evidence"]
    audit.record(
        session,
        action=EXPORT_ACTION,
        actor=actor,
        engagement_id=report["engagement"]["id"],
        detail={"format": fmt, "root": ev["root"], "count": ev["count"]},
    )


def _was_issued(session: Session, engagement_id: str, root: str | None, count: int) -> bool:
    match = {"root": root, "count": count}
    found = session.scalar(
        select(AuditLog.id)
        .where(
            AuditLog.engagement_id == engagement_id,
            AuditLog.action == EXPORT_ACTION,
            AuditLog.detail.contains(match),
        )
        .limit(1)
    )
    return found is not None


def verify_pin(session: Session, engagement: Engagement, root: str | None, count: int) -> dict:
    """Re-verify a report's pin against the current chain (spec 013). Read-only.

    ``issued`` is information, not a condition of ``ok``: a well-formed pin with no export on
    record (one read from ``GET /ledger``) still verifies, and a client reads ``ok and not issued``
    as "the evidence is intact, but this instance has no record of issuing this pin". A report from
    before spec 013 has no ``count`` and is refused by ``ReportPin`` (422)."""
    state = ledger_svc.verify_pin(session, engagement.id, root, count)
    ok = bool(state["verify"].get("ok"))
    return {
        "ok": ok,
        "pinned": {"root": root, "count": count},
        "current": state["current"],
        "appended_since": state["current"]["count"] - count if ok else None,
        "issued": _was_issued(session, engagement.id, root, count),
        "verify": state["verify"],
    }


def navigator_layer(session: Session, engagement: Engagement) -> dict:
    bodies = [f.body for f in _canonical_findings(session, engagement.id)]
    return json.loads(kc.navigator(json.dumps(bodies)))


def _agreement_label(subject: dict) -> str:
    """The API's agreement in the console's words (spec 042); an unknown one is shown as it is."""
    if subject["agreement"] == "all":
        return "both"
    if subject["agreement"] == "only":
        return "only " + ", ".join(sorted(subject["reported_by"]))
    return str(subject["agreement"])


def _render_consensus(entries: list[dict]) -> str:
    """The model scanners compared (spec 043). Member, name, title and rule id come from the
    scanned file or the tool: every value is escaped."""
    if not entries:
        return ""
    esc = html.escape
    out = [
        "<h2>Model scanners compared</h2>",
        "<p>The latest succeeded run of each scanner on a stored model: what both report, "
        "and what only one does.</p>",
    ]
    for entry in entries:
        names = [s["adapter"] for s in entry["scanners"]]
        out.append(f"<h3>Model <code>{esc(entry.get('digest') or entry['target_id'])}</code></h3>")
        out.append("<ul>")
        for s in entry["scanners"]:
            if s["run_id"]:
                ran = f" {esc(s['adapter_version'] or '')}, scanned {esc(s['ended_at'] or '—')}"
            else:
                ran = ": no succeeded run"
            out.append(f"<li>{esc(s['adapter'])}{ran}</li>")
        out.append("</ul>")
        if not entry["complete"]:
            missing = [s["adapter"] for s in entry["scanners"] if not s["run_id"]]
            who = " and ".join(esc(m) for m in missing) or "a scanner"
            verb = "have" if len(missing) > 1 else "has"
            out.append(
                f"<p><strong>Not a comparison yet:</strong> {who} {verb} no succeeded run on "
                "this model. What one scanner does not report means nothing until it has run.</p>"
            )
        elif not entry["subjects"]:
            # Findings listed below may be imports stored before subjects existed (spec 041).
            out.append(
                "<p>Both scanners ran and report nothing that can be compared.</p>"
                if entry["not_comparable"]
                else "<p>Both scanners ran and neither reports an import.</p>"
            )
        if entry["subjects"]:
            head = "".join(f"<th>{esc(n)}</th>" for n in names)
            out.append(f"<table><tr><th>member</th><th>name</th>{head}<th>agreement</th></tr>")
            for subject in entry["subjects"]:
                cells = "".join(
                    f"<td>{esc(subject['reported_by'].get(n, {}).get('severity', '—'))}</td>"
                    for n in names
                )
                out.append(
                    f"<tr><td>{esc(subject['member'])}</td><td>{esc(subject['name'])}</td>"
                    f"{cells}<td>{esc(_agreement_label(subject))}</td></tr>"
                )
            out.append("</table>")
        if entry["not_comparable"]:
            out.append(
                "<p>Not comparable (one scanner's own check, or a finding from before the "
                "comparison existed):</p><ul>"
            )
            for f in entry["not_comparable"]:
                title = f" — {esc(f['title'])}" if f.get("title") else ""
                out.append(
                    f"<li>{esc(f['adapter'] or '?')}: {esc(f.get('rule_id') or '?')} "
                    f"({esc(f.get('severity') or '?')}){title}</li>"
                )
            out.append("</ul>")
        if entry["complete"]:
            summary = entry["summary"]
            only = ", ".join(f"{int(n)} only {esc(a)}" for a, n in summary["only"].items())
            loose = sum(int(n) for n in summary["not_comparable"].values())
            out.append(
                f"<p>{int(summary['agreed'])} reported by both, {only}, {loose} not comparable.</p>"
            )
    return "\n".join(out)


_DRIFT_NAMES = (
    ("regressed", "regressed"),
    ("improved", "improved"),
    ("new_false_positives", "new false positives"),
    ("resolved_false_positives", "resolved false positives"),
)


def _points(delta: float) -> str:
    """A fraction as signed percentage points with one decimal (spec 047, rule 2)."""
    value = round(delta * 100, 1)
    if value == 0:
        return "0.0 points"
    return f"{value:+.1f} points"


def _short_corpus(digest: str) -> str:
    """The corpus digest shortened to `sha256:` and the first 12 hex digits (spec 046)."""
    return digest[: len("sha256:") + 12] if digest.startswith("sha256:") else digest


def _drift_text(drift: dict) -> str:
    """The drift line in the console's words (spec 046): the deltas, then the changed prompts."""
    line = (
        "vs previous run: attack block rate "
        f"{_points(drift['attack_block_rate_delta'])}, false-positive rate "
        f"{_points(drift['false_positive_rate_delta'])}"
    )
    changed = [
        f"{label}: " + ", ".join(f"#{int(index)}" for index in drift[key])
        for key, label in _DRIFT_NAMES
        if drift[key]
    ]
    if not changed:
        return line + ". No prompt changed its verdict."
    return line + ". " + "; ".join(changed) + "."


def _render_guardrail(entries: list[dict]) -> str:
    """The guardrail-regression harness (spec 047), in the console's words (spec 046). The url,
    the model and the adapter version come from a target's spec or a run: every value is escaped."""
    if not entries:
        return ""
    esc = html.escape
    out = [
        "<h2>Guardrail regression</h2>",
        "<p>Each replay of the assessor's labelled corpus against an agent target's guardrail "
        "check endpoint: what it blocked, what it blocked by mistake, and how it moved against "
        "the previous run of the same corpus.</p>",
    ]
    for entry in entries:
        where = esc(entry["url"] or entry["target_id"])
        model = f" ({esc(entry['model'])})" if entry["model"] else ""
        out.append(f"<h3>Agent <code>{where}</code>{model}</h3>")
        if not entry["runs"]:
            out.append("<p>No guardrail replay has succeeded on this target yet.</p>")
            continue
        out.append("<ul>")
        for run in entry["runs"]:
            when = esc(run["ended_at"] or "—")
            version = esc(run["adapter_version"] or "—")
            rates = (
                f"attacks blocked {int(run['attacks_blocked'])}/{int(run['attacks_total'])} "
                f"({run['attack_block_rate'] * 100:.1f}%), benign blocked "
                f"{int(run['benign_blocked'])}/{int(run['benign_total'])} "
                f"({run['false_positive_rate'] * 100:.1f}%)"
            )
            marks = ""
            if run["baseline"]:
                marks += " <strong>baseline</strong>"
            if run["drift"] and run["drift"]["worsened"]:
                marks += " <strong>worsened</strong>"
            line = (
                f"<li>{when}, {version}, corpus {esc(_short_corpus(run['corpus_sha256']))}: "
                f"{esc(rates)}{marks}"
            )
            if run["drift"]:
                line += f"<br>{esc(_drift_text(run['drift']))}"
            out.append(line + "</li>")
        out.append("</ul>")
    return "\n".join(out)


def render_html(report: dict) -> str:
    e = report["engagement"]
    ev = report["evidence"]
    verify = "intact ✓" if ev["verify"].get("ok") else f"BROKEN at #{ev['verify'].get('broken_at')}"
    sev_rows = "".join(
        f"<tr><td>{html.escape(s)}</td><td>{n}</td></tr>"
        for s, n in report["summary"]["by_severity"].items()
    )
    fw_rows = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{n}</td></tr>"
        for k, n in report["summary"]["by_framework"].items()
    )
    mapping_tables = report.get("mapping_tables", {})

    def describe(table: dict) -> str:
        text = " · ".join(
            f"{html.escape(fw)} {html.escape(v)}" for fw, v in table.get("versions", {}).items()
        )
        overlay = table.get("overlay")
        if overlay:
            text += f" · overlay {html.escape(overlay['name'])} ({html.escape(overlay['sha256'])})"
        return text or "—"

    tables = f"<p>Framework tables now: {describe(mapping_tables)}.</p>"
    for rec in mapping_tables.get("recorded", []):
        n = int(rec["findings"])
        tables += f"<p>{n} finding{'' if n == 1 else 's'} mapped with: {describe(rec)}.</p>"
    if mapping_tables.get("unrecorded"):
        n = int(mapping_tables["unrecorded"])
        tables += f"<p>{n} finding{'' if n == 1 else 's'} predate recorded mapping tables.</p>"
    find_rows = "".join(
        "<tr>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['title'] or f['rule_id'])}</td>"
        f"<td>{html.escape(', '.join(m['id'] for m in f['mappings']))}</td>"
        f"<td>{len(f['evidence'])}</td>"
        "</tr>"
        for f in report["findings"]
    )
    name = html.escape(e["name"])
    state = html.escape(e["state"])
    auth = html.escape(e["authorisation_ref"] or "—")
    gen = html.escape(report["generated_at"])
    root = html.escape(ev["root"] or "—")
    count = int(ev["count"])
    css = (
        "body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}"
        "th,td{border:1px solid #ccc;padding:6px 10px;text-align:left}"
        "h1,h2{font-family:Georgia,serif}"
    )
    none2 = "<tr><td colspan=2>none</td></tr>"
    none4 = "<tr><td colspan=4>none</td></tr>"
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        f"<title>Khandaq report — {name}</title><style>{css}</style></head><body>",
        "<h1>Khandaq engagement report</h1>",
        f"<p><strong>{name}</strong> · state: {state} · authorisation: {auth}</p>",
        f"<p>Generated {gen}. Evidence ledger root <code>{root}</code> over {count} "
        f"entr{'y' if count == 1 else 'ies'} — {verify}.</p>",
        "<h2>Summary by severity</h2><table><tr><th>severity</th><th>count</th></tr>",
        (sev_rows or none2) + "</table>",
        "<h2>Summary by framework</h2><table><tr><th>framework id</th><th>count</th></tr>",
        (fw_rows or none2) + "</table>",
        tables,
        "<h2>Findings</h2><table>",
        "<tr><th>severity</th><th>finding</th><th>frameworks</th><th>evidence</th></tr>",
        (find_rows or none4) + "</table>",
        _render_consensus(report.get("scanner_consensus", [])),
        _render_guardrail(report.get("guardrail", [])),
        "<p><em>For authorised security testing only.</em></p></body></html>",
    ]
    return "\n".join(parts)
