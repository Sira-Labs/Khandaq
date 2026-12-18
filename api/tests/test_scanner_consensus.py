"""What both model scanners report, and what only one does (spec 041).

Findings are stored through the run path (claim, execute, seal) with a runner that stands in
for the scanner images and returns what their wrappers return. Everything is synthetic.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
STRANGER = {"X-Khandaq-Dev-User": "stranger@test"}
OCTET = {"Content-Type": "application/octet-stream"}
EVIDENCE_KEY = "synthetic-test-evidence-key-0123456789"
MODEL = b"synthetic model bytes \x00\x01 " * 40
MEMBER = "model.zip:archive/data.pkl"


def _digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _sha(text_: str) -> str:
    return hashlib.sha256(text_.encode()).hexdigest()


def reported(tool: str, module: str, name: str, *, severity="critical", member=MEMBER) -> dict:
    """A finding as a scanner's wrapper emits it for an import: its own rule and location, and
    the subject both wrappers form the same way (spec 041)."""
    rule = "modelscan.unsafe-operator" if tool == "modelscan" else "modelaudit.S115"
    # As the wrappers do: each tool hashes the name its own way in the location.
    logical = json.dumps([module, name]) if tool == "modelscan" else f"{module}.{name}"
    return {
        "schema": "khandaq.finding/2",
        "rule_id": rule,
        "title": f"{tool}: {module}.{name} (in {member})",
        "severity": severity,
        "confidence": "firm",
        "source": {"tool": tool, "version": "synthetic"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": member[:40],
                        "properties": {"nameSha256": _sha(member)},
                    }
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": f"{module}.{name}"[:30],
                        "properties": {"nameSha256": _sha(logical)},
                    }
                ],
            }
        ],
        "x-khandaq": {
            "phase": "08-supply-chain",
            "mappings": [],
            "evidence": [],
            "subject": {
                "kind": "unsafe-import",
                "member_sha256": _sha(member),
                "name_sha256": _sha(json.dumps([module, name])),
            },
        },
    }


def structural(tool: str, rule: str, severity: str = "info") -> dict:
    """A finding with no subject: one tool's own check, with nothing to compare it to."""
    finding = reported(tool, "x", rule)
    finding["rule_id"] = f"{tool}.{rule}"
    finding["title"] = f"{tool}: {rule}"
    finding["severity"] = severity
    del finding["x-khandaq"]["subject"]
    return finding


class ScannerRunner:
    """Stands in for a scanner image: returns the findings it is given, with one report."""

    def __init__(self, findings: list[dict]) -> None:
        self.findings = findings

    def run(self, request: dict, credential: str | None = None, inputs: dict | None = None):
        content = b'{"synthetic":"report"}\n'
        findings = []
        for finding in self.findings:
            findings.append(
                {
                    **json.loads(json.dumps(finding)),
                    "engagement_id": request["engagement_id"],
                    "run_id": request["run_id"],
                    "_evidence_local": ["report.json"],
                }
            )
        return {
            "evidence": [
                {
                    "local_id": "report.json",
                    "kind": "report",
                    "object_key": "{engagement_id}/{run_id}/report.json".format(**request),
                    "sha256": _digest(content),
                    "bytes": len(content),
                    "redacted": False,
                    "content": content,
                }
            ],
            "findings": findings,
        }


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    from khandaq import main, migrate
    from khandaq import models as m
    from khandaq.deps import get_session
    from khandaq.settings import get_settings

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)

    def _get_session():
        with Session(eng) as s:
            try:
                yield s
            except Exception:
                s.rollback()
                raise

    settings = get_settings()
    names = ("evidence_dir", "evidence_key", "object_store_url")
    previous = {name: getattr(settings, name) for name in names}
    settings.evidence_dir = str(tmp_path_factory.mktemp("evidence"))
    settings.evidence_key = EVIDENCE_KEY
    settings.object_store_url = ""
    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    with Session(eng) as s:
        s.add(m.User(email="stranger@test", org_role="member"))
        s.commit()
    yield TestClient(app), eng
    for name, value in previous.items():
        setattr(settings, name, value)
    eng.dispose()


def _engagement(client, name: str) -> dict:
    """An active engagement with one stored model in scope by digest, and an LLM endpoint."""
    eng_id = client.post("/api/engagements", json={"name": name}, headers=OWNER).json()["id"]

    def target(kind: str, spec: dict) -> str:
        r = client.post(
            f"/api/engagements/{eng_id}/targets", json={"type": kind, "spec": spec}, headers=OWNER
        )
        assert r.status_code == 201, r.text
        return r.json()["id"]

    ids = {
        "eng": eng_id,
        "model": target("model_artifact", {"digest": _digest(MODEL)}),
        "llm": target("llm_endpoint", {"base_url": "https://gw.acme.test/v1/chat"}),
    }
    r = client.put(
        f"/api/engagements/{eng_id}/targets/{ids['model']}/artefact",
        content=MODEL,
        headers={**OWNER, **OCTET},
    )
    assert r.status_code == 201, r.text
    scope = {
        "allow": {
            "model_artifact": [{"digest": _digest(MODEL)}],
            "llm_endpoint": [{"host": "gw.acme.test"}],
        },
        "deny": [],
        "roe": {},
    }
    assert client.put(f"/api/engagements/{eng_id}/scope", json=scope, headers=OWNER).is_success
    r = client.post(
        f"/api/engagements/{eng_id}/activate", json={"authorisation_ref": "SOW-1"}, headers=OWNER
    )
    assert r.status_code == 200, r.text
    return ids


def _scan(client, db, ids: dict, adapter: str, findings: list[dict], *, fail: bool = False) -> str:
    """One scanner run through the worker's own sequence; returns the run id."""
    from khandaq import runs

    r = client.post(
        f"/api/engagements/{ids['eng']}/runs",
        json={"adapter": adapter, "target_id": ids["model"], "params": {}},
        headers=OWNER,
    )
    assert r.status_code == 201 and r.json()["state"] == "queued", r.text
    run_id = r.json()["id"]
    with db.begin() as conn:
        conn.execute(
            text("UPDATE runs SET state = 'failed' WHERE state = 'queued' AND id <> :r"),
            {"r": run_id},
        )

    class Failing(ScannerRunner):
        def run(self, request, credential=None, inputs=None):
            raise RuntimeError("the scan did not complete")

    runner = Failing(findings) if fail else ScannerRunner(findings)
    with Session(db) as session:
        assert runs.claim_next_run(session) == run_id
        state = runs.execute_run(session, run_id, runner=runner).state
    assert state == ("failed" if fail else "succeeded")
    return run_id


def _consensus(client, ids: dict, target: str = "model", headers=OWNER):
    return client.get(
        f"/api/engagements/{ids['eng']}/targets/{ids[target]}/scanner-consensus", headers=headers
    )


def test_what_both_report_and_what_only_one_does(env):
    client, db = env
    ids = _engagement(client, "two scanners")
    first = _scan(
        client,
        db,
        ids,
        "modelscan",
        [reported("modelscan", "builtins", "getattr"), reported("modelscan", "os", "popen")],
    )
    second = _scan(
        client,
        db,
        ids,
        "modelaudit",
        [
            reported("modelaudit", "builtins", "getattr", severity="medium"),
            reported("modelaudit", "numpy", "reconstruct"),
            structural("modelaudit", "numpy_check"),
        ],
    )
    body = _consensus(client, ids).json()
    assert body["target_id"] == ids["model"] and body["complete"] is True
    assert [(s["adapter"], s["run_id"]) for s in body["scanners"]] == [
        ("modelaudit", second),
        ("modelscan", first),
    ]
    by_name = {s["name"]: s for s in body["subjects"]}
    assert set(by_name) == {"builtins.getattr", "os.popen", "numpy.reconstruct"}
    both = by_name["builtins.getattr"]
    assert both["agreement"] == "all" and both["member"] == MEMBER
    assert {tool: r["severity"] for tool, r in both["reported_by"].items()} == {
        "modelscan": "critical",
        "modelaudit": "medium",
    }
    # Two findings in the inbox, each a tool's own: nothing was merged.
    listed = client.get(f"/api/engagements/{ids['eng']}/findings", headers=OWNER).json()
    inbox = {f["id"] for f in listed}
    assert {r["finding_id"] for r in both["reported_by"].values()} <= inbox
    assert len({r["finding_id"] for r in both["reported_by"].values()}) == 2
    assert by_name["os.popen"]["agreement"] == "only"
    assert list(by_name["os.popen"]["reported_by"]) == ["modelscan"]
    assert list(by_name["numpy.reconstruct"]["reported_by"]) == ["modelaudit"]
    assert [(n["adapter"], n["rule_id"]) for n in body["not_comparable"]] == [
        ("modelaudit", "modelaudit.numpy_check")
    ]
    assert body["summary"] == {
        "agreed": 1,
        "only": {"modelaudit": 1, "modelscan": 1},
        "not_comparable": {"modelaudit": 1, "modelscan": 0},
    }


def test_one_scanner_alone_is_not_a_consensus(env):
    client, db = env
    ids = _engagement(client, "one scanner")
    empty = _consensus(client, ids).json()
    assert empty["complete"] is False and empty["subjects"] == []
    assert [s["run_id"] for s in empty["scanners"]] == [None, None]

    _scan(client, db, ids, "modelscan", [reported("modelscan", "builtins", "getattr")])
    # The other scanner ran and failed: it reported nothing that can be compared.
    _scan(client, db, ids, "modelaudit", [], fail=True)
    body = _consensus(client, ids).json()
    assert body["complete"] is False
    assert [s["agreement"] for s in body["subjects"]] == ["unconfirmed"]
    assert body["summary"]["agreed"] == 0 and body["summary"]["only"] == {
        "modelaudit": 0,
        "modelscan": 0,
    }
    by_adapter = {s["adapter"]: s["run_id"] for s in body["scanners"]}
    assert by_adapter["modelaudit"] is None and by_adapter["modelscan"] is not None


def test_the_latest_succeeded_run_counts(env):
    client, db = env
    ids = _engagement(client, "scanned twice")
    _scan(client, db, ids, "modelscan", [reported("modelscan", "os", "popen")])
    _scan(client, db, ids, "modelaudit", [reported("modelaudit", "builtins", "getattr")])
    latest = _scan(client, db, ids, "modelscan", [reported("modelscan", "builtins", "getattr")])
    # A later run that failed does not replace the last one that succeeded.
    _scan(client, db, ids, "modelscan", [], fail=True)
    body = _consensus(client, ids).json()
    assert {s["adapter"]: s["run_id"] for s in body["scanners"]}["modelscan"] == latest
    assert [(s["name"], s["agreement"]) for s in body["subjects"]] == [("builtins.getattr", "all")]


def test_names_that_look_alike_are_two_subjects(env):
    """The shown names are cut (here at 30 characters); the digests of the names as reported
    decide, so two long names with the same start are not taken for one."""
    client, db = env
    ids = _engagement(client, "long names")
    one, other = "x" * 60 + "a", "x" * 60 + "b"
    _scan(client, db, ids, "modelscan", [reported("modelscan", "pkg", one)])
    _scan(client, db, ids, "modelaudit", [reported("modelaudit", "pkg", other)])
    body = _consensus(client, ids).json()
    assert len(body["subjects"]) == 2
    assert len({s["name"] for s in body["subjects"]}) == 1  # they look the same
    assert [s["agreement"] for s in body["subjects"]] == ["only", "only"]
    # A subject that is not of the agreed form is not matched on at all.
    from khandaq.consensus import subject_key

    assert subject_key({"x-khandaq": {"subject": {"kind": "unsafe-import"}}}) is None
    assert subject_key({"x-khandaq": {"subject": "text"}}) is None
    bad = {"kind": "unsafe-import", "member_sha256": "A" * 64, "name_sha256": "b" * 64}
    assert subject_key({"x-khandaq": {"subject": bad}}) is None


def test_only_a_model_of_this_engagement(env):
    client, _ = env
    ids = _engagement(client, "access")
    other = _engagement(client, "another engagement")
    assert _consensus(client, ids, "llm").status_code == 409
    r = client.get(
        f"/api/engagements/{ids['eng']}/targets/{other['model']}/scanner-consensus", headers=OWNER
    )
    assert r.status_code == 404
    r = client.get(
        f"/api/engagements/{ids['eng']}/targets/tgt_unknown/scanner-consensus", headers=OWNER
    )
    assert r.status_code == 404
    # A signed-in user who is no member of the engagement gets nothing about it.
    assert _consensus(client, ids, headers=STRANGER).status_code in (403, 404)


def test_the_view_writes_nothing(env):
    client, db = env
    ids = _engagement(client, "read only")
    _scan(client, db, ids, "modelscan", [reported("modelscan", "builtins", "getattr")])
    _scan(client, db, ids, "modelaudit", [reported("modelaudit", "builtins", "getattr")])

    def state() -> list:
        with db.connect() as conn:
            return [
                conn.execute(
                    text(f"SELECT count(*) FROM {table} WHERE engagement_id = :e"),
                    {"e": ids["eng"]},
                ).scalar_one()
                for table in ("audit_log", "findings", "runs", "evidence")
            ] + list(
                conn.execute(
                    text(
                        "SELECT id, fingerprint, canonical, status, body::text FROM findings "
                        "WHERE engagement_id = :e ORDER BY id"
                    ),
                    {"e": ids["eng"]},
                ).all()
            )

    before = state()
    assert _consensus(client, ids).json()["summary"]["agreed"] == 1
    assert state() == before


# --- spec 043: the comparison in the exported report --------------------------------------------


def _report(client, ids: dict) -> dict:
    r = client.get(f"/api/engagements/{ids['eng']}/report", headers=OWNER)
    assert r.status_code == 200, r.text
    return r.json()


def _report_html(client, ids: dict) -> str:
    r = client.get(f"/api/engagements/{ids['eng']}/report.html", headers=OWNER)
    assert r.status_code == 200, r.text
    return r.text


def test_the_report_carries_the_comparison(env):
    client, db = env
    ids = _engagement(client, "report: two scanners")
    _scan(
        client,
        db,
        ids,
        "modelscan",
        [reported("modelscan", "builtins", "getattr"), reported("modelscan", "os", "popen")],
    )
    _scan(
        client,
        db,
        ids,
        "modelaudit",
        [
            reported("modelaudit", "builtins", "getattr", severity="medium"),
            structural("modelaudit", "numpy_check"),
        ],
    )
    report = _report(client, ids)
    # One answer: the entry is the API's own, plus the model's digest.
    assert report["scanner_consensus"] == [
        {"digest": _digest(MODEL), **_consensus(client, ids).json()}
    ]
    entry = report["scanner_consensus"][0]
    assert entry["complete"] is True and entry["summary"]["agreed"] == 1
    in_report = {f["id"] for f in report["findings"]}
    referenced = {r["finding_id"] for s in entry["subjects"] for r in s["reported_by"].values()}
    referenced |= {n["finding_id"] for n in entry["not_comparable"]}
    assert referenced and referenced <= in_report
    # The pin is taken as before and re-verifies.
    verified = client.post(
        f"/api/engagements/{ids['eng']}/report/verify", json=report["evidence"], headers=OWNER
    ).json()
    assert verified["ok"] is True and verified["issued"] is True

    page = _report_html(client, ids)
    assert "<h2>Model scanners compared</h2>" in page
    assert f"<code>{_digest(MODEL)}</code>" in page
    assert (
        "<tr><th>member</th><th>name</th><th>modelaudit</th><th>modelscan</th>"
        "<th>agreement</th></tr>"
    ) in page
    assert "<td>builtins.getattr</td><td>medium</td><td>critical</td><td>both</td>" in page
    assert "<td>os.popen</td><td>—</td><td>critical</td><td>only modelscan</td>" in page
    assert "<li>modelaudit: modelaudit.numpy_check (info) — modelaudit: numpy_check</li>" in page
    assert "1 reported by both, 0 only modelaudit, 1 only modelscan, 1 not comparable." in page


def test_the_report_says_when_it_is_not_a_comparison(env):
    client, db = env
    ids = _engagement(client, "report: one scanner")
    # Never scanned: listed, not left out.
    entry = _report(client, ids)["scanner_consensus"][0]
    assert entry["complete"] is False and entry["subjects"] == []
    assert [s["run_id"] for s in entry["scanners"]] == [None, None]
    page = _report_html(client, ids)
    assert "<li>modelaudit: no succeeded run</li>" in page
    assert "<li>modelscan: no succeeded run</li>" in page
    assert "modelaudit and modelscan have no succeeded run on this model" in page

    _scan(client, db, ids, "modelscan", [reported("modelscan", "os", "popen")])
    page = _report_html(client, ids)
    assert "<strong>Not a comparison yet:</strong> modelaudit has no succeeded run" in page
    assert "<td>os.popen</td><td>—</td><td>critical</td><td>unconfirmed</td>" in page
    # One scanner's silence is not a second opinion: no verdict and no counts.
    assert "only modelscan" not in page and "reported by both" not in page


def test_the_report_shows_model_text_as_text(env):
    client, db = env
    ids = _engagement(client, "report: markup")
    marked = reported("modelscan", "<b>mod</b>", "<i>n</i>", member="a.zip:<img src=x>")
    loose = structural("modelscan", "check")
    loose["title"] = "<script>synthetic</script>"
    _scan(client, db, ids, "modelscan", [marked, loose])
    _scan(client, db, ids, "modelaudit", [])
    page = _report_html(client, ids)
    section = page[page.index("<h2>Model scanners compared</h2>") :]
    assert (
        "<td>a.zip:&lt;img src=x&gt;</td><td>&lt;b&gt;mod&lt;/b&gt;.&lt;i&gt;n&lt;/i&gt;</td>"
        in section
    )
    assert "&lt;script&gt;synthetic&lt;/script&gt;" in section
    for raw in ("<img", "<b>", "<i>", "<script"):
        assert raw not in page


def test_the_report_writes_only_its_audit_row(env):
    client, db = env
    ids = _engagement(client, "report: read only")
    _scan(client, db, ids, "modelscan", [reported("modelscan", "builtins", "getattr")])
    _scan(client, db, ids, "modelaudit", [reported("modelaudit", "builtins", "getattr")])

    def counts() -> dict:
        with db.connect() as conn:
            return {
                table: conn.execute(
                    text(f"SELECT count(*) FROM {table} WHERE engagement_id = :e"),
                    {"e": ids["eng"]},
                ).scalar_one()
                for table in ("audit_log", "findings", "runs", "evidence", "targets")
            }

    def findings() -> list:
        with db.connect() as conn:
            return list(
                conn.execute(
                    text(
                        "SELECT id, fingerprint, canonical, status, body::text FROM findings "
                        "WHERE engagement_id = :e ORDER BY id"
                    ),
                    {"e": ids["eng"]},
                ).all()
            )

    before, rows = counts(), findings()
    ledger = client.get(f"/api/engagements/{ids['eng']}/ledger", headers=OWNER).json()
    assert _report(client, ids)["scanner_consensus"][0]["summary"]["agreed"] == 1
    assert counts() == {**before, "audit_log": before["audit_log"] + 1}
    assert findings() == rows
    assert client.get(f"/api/engagements/{ids['eng']}/ledger", headers=OWNER).json() == ledger


def test_a_run_finishing_during_the_export_is_in_both_or_in_neither(env, monkeypatch):
    """PR #113 review: findings and comparison are read from one snapshot."""
    from khandaq import reports, runs

    client, db = env
    ids = _engagement(client, "report: snapshot")
    _scan(client, db, ids, "modelscan", [reported("modelscan", "os", "popen")])
    queued = client.post(
        f"/api/engagements/{ids['eng']}/runs",
        json={"adapter": "modelaudit", "target_id": ids["model"], "params": {}},
        headers=OWNER,
    ).json()["id"]
    with db.begin() as conn:
        conn.execute(
            text("UPDATE runs SET state = 'failed' WHERE state = 'queued' AND id <> :r"),
            {"r": queued},
        )
    read_findings = reports._canonical_findings
    finished = []

    def findings_then_a_run_finishes(session, engagement_id):
        rows = read_findings(session, engagement_id)
        if not finished:  # the second scanner commits between the report's two reads
            with Session(db) as other:
                assert runs.claim_next_run(other) == queued
                runner = ScannerRunner([reported("modelaudit", "numpy", "reconstruct")])
                finished.append(runs.execute_run(other, queued, runner=runner).state)
        return rows

    def referenced(entry: dict) -> set:
        return {r["finding_id"] for s in entry["subjects"] for r in s["reported_by"].values()}

    monkeypatch.setattr(reports, "_canonical_findings", findings_then_a_run_finishes)
    report = _report(client, ids)
    assert finished == ["succeeded"]
    entry = report["scanner_consensus"][0]
    in_report = {f["id"] for f in report["findings"]}
    assert referenced(entry) and referenced(entry) <= in_report
    # Neither: the report is of the state before that run.
    assert entry["complete"] is False and [s["name"] for s in entry["subjects"]] == ["os.popen"]
    assert len(in_report) == 1
    # The next report has it in both.
    report = _report(client, ids)
    entry = report["scanner_consensus"][0]
    assert entry["complete"] is True and len(entry["subjects"]) == 2
    assert referenced(entry) == {f["id"] for f in report["findings"]}


def test_an_export_holds_one_connection_at_a_time(env):
    """PR #113 review: a second pooled connection per export could starve the pool."""
    from sqlalchemy import event

    client, db = env
    ids = _engagement(client, "report: one connection")
    _scan(client, db, ids, "modelscan", [reported("modelscan", "os", "popen")])
    out = {"now": 0, "most": 0}

    def checkout(*_):
        out["now"] += 1
        out["most"] = max(out["most"], out["now"])

    def checkin(*_):
        out["now"] -= 1

    event.listen(db, "checkout", checkout)
    event.listen(db, "checkin", checkin)
    try:
        report = _report(client, ids)
        page = _report_html(client, ids)
    finally:
        event.remove(db, "checkout", checkout)
        event.remove(db, "checkin", checkin)
    assert report["scanner_consensus"] and "Model scanners compared" in page
    assert out["most"] == 1 and out["now"] == 0


def test_the_report_does_not_say_no_import_over_findings_it_cannot_compare(env):
    client, db = env
    ids = _engagement(client, "report: nothing comparable")
    _scan(client, db, ids, "modelscan", [])
    _scan(client, db, ids, "modelaudit", [])
    assert "Both scanners ran and neither reports an import." in _report_html(client, ids)
    # A finding without a subject may be an import stored before subjects existed.
    _scan(client, db, ids, "modelaudit", [structural("modelaudit", "legacy_import", "high")])
    page = _report_html(client, ids)
    assert "Both scanners ran and report nothing that can be compared." in page
    assert "neither reports an import" not in page
    assert "<li>modelaudit: modelaudit.legacy_import (high)" in page
