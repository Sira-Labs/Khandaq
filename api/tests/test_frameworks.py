"""Integration tests for the framework-filtered report and the coverage export (spec 051)."""

from __future__ import annotations

import csv
import io
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
SCOPE = {
    "allow": {"llm_endpoint": [{"host": "gw.acme.test", "models": ["assistant-v3"]}]},
    "deny": [],
    "roe": {},
}
TABLE = {"atlas": "v2026.09", "owasp-llm-2026": "2026"}


@pytest.fixture(scope="module")
def eng():
    from khandaq import migrate

    engine = create_engine(TEST_URL, future=True)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def client(eng):
    from khandaq import main
    from khandaq.deps import get_session

    def _get_session():
        with Session(eng) as s:
            try:
                yield s
            except Exception:
                s.rollback()
                raise

    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    yield TestClient(app)


def _engagement_with_findings(client, name="frameworks"):
    """An engagement with the echo adapter's two canonical findings (echo.inject, echo.leak)."""
    eng_id = client.post("/api/engagements", json={"name": name}, headers=OWNER).json()["id"]
    tid = client.post(
        f"/api/engagements/{eng_id}/targets",
        json={"type": "llm_endpoint", "spec": {"host": "gw.acme.test", "model": "assistant-v3"}},
        headers=OWNER,
    ).json()["id"]
    client.put(f"/api/engagements/{eng_id}/scope", json=SCOPE, headers=OWNER)
    client.post(
        f"/api/engagements/{eng_id}/activate", json={"authorisation_ref": "SOW-1"}, headers=OWNER
    )
    r = client.post(
        f"/api/engagements/{eng_id}/runs", json={"adapter": "echo", "target_id": tid}, headers=OWNER
    )
    assert r.status_code in (200, 201), r.text
    return eng_id


def _add_finding(engine, eng_id, *, rule, mappings, severity="medium", recorded=None):
    """A canonical finding with the given mappings, inserted beside the echo findings."""
    from khandaq import models as m

    with Session(engine) as s:
        run = s.scalars(select(m.Run).where(m.Run.engagement_id == eng_id)).first()
        assert run is not None
        xk: dict = {"phase": "04-prompt-injection", "mappings": mappings, "evidence": []}
        if recorded is not None:
            xk["mapping_table"] = recorded
        s.add(
            m.Finding(
                engagement_id=eng_id,
                run_id=run.id,
                fingerprint=f"fp-{rule}",
                canonical=True,
                rule_id=rule,
                title=f"custom: {rule}",
                severity=severity,
                confidence="firm",
                status="open",
                body={"x-khandaq": xk},
            )
        )
        s.commit()


def _by_name(body):
    return {fw["framework"]: fw for fw in body["frameworks"]}


def _audit_details(engine, eng_id, action="report.exported"):
    from khandaq import models as m

    with Session(engine) as s:
        rows = s.scalars(
            select(m.AuditLog)
            .where(m.AuditLog.engagement_id == eng_id, m.AuditLog.action == action)
            .order_by(m.AuditLog.at, m.AuditLog.id)
        ).all()
        return [r.detail for r in rows]


def test_the_report_carries_the_coverage_of_every_framework(client):
    eng_id = _engagement_with_findings(client, "coverage")
    body = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    assert "filter" not in body
    # Every framework of the table in effect, sorted; owasp-agentic is listed with nothing in it.
    assert [fw["framework"] for fw in body["frameworks"]] == [
        "atlas",
        "nist-ai-rmf",
        "owasp-agentic",
        "owasp-llm-2025",
        "owasp-llm-2026",
    ]
    by = _by_name(body)
    atlas = by["atlas"]
    assert atlas["version"] == "v2026.09"
    assert atlas["source"] == "https://atlas.mitre.org/techniques/"
    assert atlas["findings"] == 2
    assert atlas["entries"] == [
        {"id": "AML.T0051", "findings": 1},
        {"id": "AML.T0057", "findings": 1},
    ]
    assert by["owasp-llm-2026"]["version"] == "2026"
    assert by["owasp-llm-2026"]["findings"] == 2
    assert [e["id"] for e in by["owasp-llm-2026"]["entries"]] == ["LLM01", "LLM02"]
    # Entry ids sort as strings.
    assert [e["id"] for e in by["nist-ai-rmf"]["entries"]] == ["MEASURE-2.10", "MEASURE-2.7"]
    empty = by["owasp-agentic"]
    assert empty["version"] == "2026" and empty["source"]
    assert empty["findings"] == 0 and empty["entries"] == []
    assert body["unmapped"] == {"findings": 0, "entries": []}


def test_a_framework_filter_narrows_the_report_to_that_framework(client, eng):
    eng_id = _engagement_with_findings(client, "filter")
    _add_finding(
        eng,
        eng_id,
        rule="acme.custom",
        mappings=[{"framework": "atlas", "id": "AML.T0043"}],
        recorded={"versions": TABLE, "overlay": None},
    )
    whole = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    assert whole["summary"]["total"] == 3

    r = client.get(f"/api/engagements/{eng_id}/report", params={"framework": "owasp-llm-2026"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["total"] == 2
    assert body["summary"]["by_severity"] == {"high": 1, "low": 1}
    assert {f["rule_id"] for f in body["findings"]} == {"echo.inject", "echo.leak"}
    assert set(body["summary"]["by_framework"]) == {
        "owasp-llm-2026:LLM01",
        "owasp-llm-2026:LLM02",
    }
    assert body["filter"] == {"framework": "owasp-llm-2026", "version": "2026"}
    assert [fw["framework"] for fw in body["frameworks"]] == ["owasp-llm-2026"]
    assert body["unmapped"] == {"findings": 0, "entries": []}
    # A finding is listed whole: all its mappings, not only the filtered framework's.
    inject = next(f for f in body["findings"] if f["rule_id"] == "echo.inject")
    frameworks = {m["framework"] for m in inject["mappings"]}
    assert {"atlas", "nist-ai-rmf", "owasp-llm-2025", "owasp-llm-2026"} == frameworks

    atlas = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "atlas"}, headers=OWNER
    ).json()
    assert atlas["summary"]["total"] == 3
    assert atlas["filter"] == {"framework": "atlas", "version": "v2026.09"}
    assert atlas["frameworks"][0]["entries"] == [
        {"id": "AML.T0043", "findings": 1},
        {"id": "AML.T0051", "findings": 1},
        {"id": "AML.T0057", "findings": 1},
    ]

    # A framework of the table with no finding in it: an empty report, not an error.
    none = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "owasp-agentic"}, headers=OWNER
    )
    assert none.status_code == 200
    assert none.json()["summary"]["total"] == 0 and none.json()["findings"] == []


def test_the_filter_matches_case_insensitively_and_is_trimmed(client):
    eng_id = _engagement_with_findings(client, "case")
    r = client.get(
        f"/api/engagements/{eng_id}/report",
        params={"framework": "  OWASP-LLM-2026  "},
        headers=OWNER,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filter"] == {"framework": "owasp-llm-2026", "version": "2026"}
    assert body["summary"]["total"] == 2
    atlas = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "Atlas"}, headers=OWNER
    ).json()
    assert atlas["filter"] == {"framework": "atlas", "version": "v2026.09"}


@pytest.mark.parametrize(
    ("value", "needle"),
    [
        ("acme-none", "unknown framework 'acme-none'"),
        ("unmapped", "unknown framework 'unmapped'"),
        ("   ", "must not be blank"),
        ("\x00", "must not hold a NUL"),
        ("atlas\x00", "must not hold a NUL"),
    ],
)
def test_an_unknown_blank_nul_or_unmapped_framework_is_refused_and_never_a_500(
    client, eng, value, needle
):
    eng_id = _engagement_with_findings(client, f"refuse-{abs(hash(value)) % 10000}")
    before = len(_audit_details(eng, eng_id))
    r = client.get(f"/api/engagements/{eng_id}/report", params={"framework": value}, headers=OWNER)
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert needle in detail
    # Every refusal names the frameworks the engagement knows (spec 051).
    assert "this engagement knows:" in detail
    assert "atlas" in detail and "owasp-llm-2026" in detail
    html_bad = client.get(
        f"/api/engagements/{eng_id}/report.html", params={"framework": value}, headers=OWNER
    )
    assert html_bad.status_code == 422
    # A refused export is not recorded.
    assert len(_audit_details(eng, eng_id)) == before


def test_a_framework_recorded_on_findings_only_is_listed_and_filterable(client, eng):
    eng_id = _engagement_with_findings(client, "overlay-gone")
    _add_finding(
        eng,
        eng_id,
        rule="acme.one",
        mappings=[
            {"framework": "acme-ctl", "id": "CTL-7"},
            {"framework": "atlas", "id": "AML.T0043"},
        ],
        recorded={"versions": {"atlas": "v2026.09", "acme-ctl": "2026.1"}, "overlay": None},
    )
    _add_finding(
        eng,
        eng_id,
        rule="acme.two",
        mappings=[
            {"framework": "Acme-Ctl", "id": "CTL-7"},
            {"framework": "atlas", "id": "AML.T0043"},
        ],
        recorded={"versions": {"atlas": "v2026.09", "acme-ctl": "2026.2"}, "overlay": None},
    )
    body = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    by = _by_name(body)
    recorded = by["acme-ctl"]
    assert recorded["version"] == "2026.2"  # the latest recorded value
    assert recorded["source"] is None
    assert recorded["findings"] == 2
    assert recorded["entries"] == [{"id": "CTL-7", "findings": 2}]

    r = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "ACME-CTL"}, headers=OWNER
    )
    assert r.status_code == 200, r.text
    filtered = r.json()
    assert filtered["summary"]["total"] == 2
    assert {f["rule_id"] for f in filtered["findings"]} == {"acme.one", "acme.two"}
    assert filtered["filter"] == {"framework": "acme-ctl", "version": "2026.2"}


def test_a_filter_on_a_framework_only_a_filtered_out_finding_records_keeps_its_spelling(
    client, eng
):
    eng_id = _engagement_with_findings(client, "recorded-out")
    _add_finding(
        eng,
        eng_id,
        rule="acme.atlas-only",
        mappings=[{"framework": "atlas", "id": "AML.T0043"}],
        recorded={"versions": {"atlas": "v2026.09", "acme-ctl": "2026.5"}, "overlay": None},
    )
    r = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "ACME-CTL"}, headers=OWNER
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["total"] == 0 and body["findings"] == []
    # The framework is named and versioned by the engagement's findings, not by the empty result.
    assert body["filter"] == {"framework": "acme-ctl", "version": "2026.5"}
    assert body["frameworks"] == [
        {
            "framework": "acme-ctl",
            "version": "2026.5",
            "source": None,
            "findings": 0,
            "entries": [],
        }
    ]


def test_a_padded_or_case_variant_table_key_keeps_its_version_and_source():
    from khandaq import models as m
    from khandaq import reports

    finding = m.Finding(
        id="fnd_padded",
        engagement_id="eng_padded",
        run_id="run_padded",
        fingerprint="fp-padded",
        canonical=True,
        rule_id="acme.x",
        title="x",
        severity="low",
        confidence="firm",
        status="open",
        body={
            "x-khandaq": {
                "phase": "p",
                "mappings": [{"framework": "acme-ctl", "id": "CTL-1"}],
                "evidence": [],
            }
        },
    )
    table = {
        "versions": {" atlas ": " v2026.09 ", " Acme-Ctl ": "2026.1", "acme-ctl": "2026.2"},
        "sources": {" atlas ": "https://atlas.example/", "acme-ctl": "https://acme.example/"},
        "overlay": None,
    }
    coverage = reports._coverage([finding], table)
    by = {fw["framework"]: fw for fw in coverage["frameworks"]}
    # A padded key is matched stripped: the framework of the table keeps version and source.
    assert by["atlas"]["version"] == "v2026.09"
    assert by["atlas"]["source"] == "https://atlas.example/"
    assert by["atlas"]["findings"] == 0 and by["atlas"]["entries"] == []
    # Case-variant keys are one framework: one row, the smallest raw key's version and source.
    assert set(by) == {"atlas", "Acme-Ctl"}
    acme = by["Acme-Ctl"]
    assert acme["version"] == "2026.1"
    assert acme["source"] == "https://acme.example/"
    assert acme["entries"] == [{"id": "CTL-1", "findings": 1}]


def test_a_finding_naming_an_entry_twice_counts_once(client, eng):
    eng_id = _engagement_with_findings(client, "twice")
    _add_finding(
        eng,
        eng_id,
        rule="acme.double",
        mappings=[
            {"framework": "atlas", "id": "AML.T0043"},
            {"framework": "Atlas", "id": " AML.T0043 "},
            {"framework": "atlas", "id": "aml.t0043"},
        ],
        recorded={"versions": TABLE, "overlay": None},
    )
    body = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    atlas = _by_name(body)["atlas"]
    assert atlas["findings"] == 3
    entries = {e["id"]: e["findings"] for e in atlas["entries"]}
    # Case-insensitive framework, exact entry id: the same entry once, the lower-case one apart.
    assert entries == {"AML.T0043": 1, "AML.T0051": 1, "AML.T0057": 1, "aml.t0043": 1}


def test_unmapped_findings_are_counted_by_rule_id(client, eng):
    eng_id = _engagement_with_findings(client, "unmapped")
    _add_finding(
        eng,
        eng_id,
        rule="acme.lonely",
        mappings=[{"framework": "unmapped", "id": "acme.lonely"}],
    )
    _add_finding(eng, eng_id, rule="acme.bare", mappings=[])
    body = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    assert body["summary"]["total"] == 4
    assert body["unmapped"] == {
        "findings": 2,
        "entries": [{"id": "acme.bare", "findings": 1}, {"id": "acme.lonely", "findings": 1}],
    }
    atlas = _by_name(body)["atlas"]
    assert atlas["findings"] == 2  # the unmapped findings map into no framework
    page = client.get(f"/api/engagements/{eng_id}/report.html", headers=OWNER).text
    assert "Framework coverage" in page
    assert "2 findings map to no framework: acme.bare, acme.lonely." in page


def test_the_frameworks_export_returns_the_coverage_document(client, eng):
    eng_id = _engagement_with_findings(client, "frameworks-export")
    before = len(_audit_details(eng, eng_id))
    r = client.get(f"/api/engagements/{eng_id}/report/frameworks", headers=OWNER)
    assert r.status_code == 200
    doc = r.json()
    assert doc["engagement_id"] == eng_id and doc["generated_at"]
    assert "evidence" not in doc and "filter" not in doc
    report = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    assert doc["frameworks"] == report["frameworks"]
    assert doc["unmapped"] == report["unmapped"]
    # The coverage is a read: it issues no pin and writes no export audit entry.
    assert len(_audit_details(eng, eng_id)) == before + 1  # only the report above


def test_the_frameworks_csv_lists_every_entry_and_the_unmapped(client, eng):
    eng_id = _engagement_with_findings(client, "frameworks-csv")
    _add_finding(
        eng,
        eng_id,
        rule="acme.lonely",
        mappings=[{"framework": "unmapped", "id": "acme.lonely"}],
    )
    _add_finding(
        eng,
        eng_id,
        rule="acme.formula",
        mappings=[{"framework": "atlas", "id": "=1+1"}],
        recorded={"versions": TABLE, "overlay": None},
    )
    r = client.get(f"/api/engagements/{eng_id}/report/frameworks.csv", headers=OWNER)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-type"].endswith("charset=utf-8")
    assert f'filename="khandaq-frameworks-{eng_id}.csv"' in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff"
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0] == ["framework", "version", "entry", "findings"]
    assert all(len(row) == 4 for row in rows)
    assert r.text.endswith("\n") and "\r\n" not in r.text
    # A formula-looking entry id is written with a leading apostrophe.
    assert ["atlas", "v2026.09", "'=1+1", "1"] in rows
    assert ["atlas", "v2026.09", "AML.T0051", "1"] in rows
    assert ["atlas", "v2026.09", "AML.T0057", "1"] in rows
    assert ["owasp-llm-2026", "2026", "LLM01", "1"] in rows
    assert ["owasp-llm-2026", "2026", "LLM02", "1"] in rows
    assert ["unmapped", "", "acme.lonely", "1"] == rows[-1]
    # Empty frameworks have no rows.
    assert not any(row[0] == "owasp-agentic" for row in rows)


def test_a_filtered_export_is_audited_with_the_framework_and_an_unfiltered_one_is_not(client, eng):
    eng_id = _engagement_with_findings(client, "audit")
    plain = client.get(f"/api/engagements/{eng_id}/report", headers=OWNER).json()
    details = _audit_details(eng, eng_id)
    assert len(details) == 1 and "framework" not in details[-1]
    assert details[-1]["root"] == plain["evidence"]["root"]
    assert details[-1]["count"] == plain["evidence"]["count"]

    r = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "atlas"}, headers=OWNER
    )
    assert r.status_code == 200
    filtered = r.json()
    details = _audit_details(eng, eng_id)
    assert details[-1]["framework"] == "atlas"
    assert details[-1]["format"] == "json"
    # The filtered report pins the same evidence as the unfiltered one; the pin still verifies.
    assert filtered["evidence"]["root"] == plain["evidence"]["root"]
    assert filtered["evidence"]["count"] == plain["evidence"]["count"]
    verify = client.post(
        f"/api/engagements/{eng_id}/report/verify",
        json={"root": filtered["evidence"]["root"], "count": filtered["evidence"]["count"]},
        headers=OWNER,
    )
    assert verify.status_code == 200 and verify.json()["ok"] is True
    assert verify.json()["issued"] is True

    page = client.get(
        f"/api/engagements/{eng_id}/report.html", params={"framework": "atlas"}, headers=OWNER
    ).text
    assert "Framework: <strong>atlas</strong> (v2026.09)" in page
    assert "only the findings mapped into this framework." in page
    assert _audit_details(eng, eng_id)[-1]["format"] == "html"
    assert _audit_details(eng, eng_id)[-1]["framework"] == "atlas"


def test_the_filtered_html_names_the_filter_and_escapes_a_recorded_framework(client, eng):
    eng_id = _engagement_with_findings(client, "html-escape")
    _add_finding(
        eng,
        eng_id,
        rule="acme.evil",
        mappings=[{"framework": "evil<fw>", "id": "E-<1>"}],
        recorded={"versions": {"evil<fw>": "1"}, "overlay": None},
    )
    page = client.get(
        f"/api/engagements/{eng_id}/report.html",
        params={"framework": "evil<fw>"},
        headers=OWNER,
    ).text
    assert "evil&lt;fw&gt;" in page and "E-&lt;1&gt;" in page
    assert "<fw>" not in page and "<1>" not in page
    assert "<script>" not in page
    assert "Framework: <strong>evil&lt;fw&gt;</strong>" in page


def test_a_viewer_reads_and_a_stranger_is_refused(client, eng):
    from khandaq import models as m

    eng_id = _engagement_with_findings(client, "authz")
    with Session(eng) as s:
        viewer = m.User(email="fw-viewer@test", org_role="member")
        s.add(viewer)
        s.flush()
        s.add(m.EngagementMember(engagement_id=eng_id, user_id=viewer.id, role="viewer"))
        s.commit()
    viewer_hdr = {"X-Khandaq-Dev-User": "fw-viewer@test"}
    outsider = {"X-Khandaq-Dev-User": "fw-outsider@test"}
    urls = [
        f"/api/engagements/{eng_id}/report/frameworks",
        f"/api/engagements/{eng_id}/report/frameworks.csv",
        f"/api/engagements/{eng_id}/report?framework=atlas",
        f"/api/engagements/{eng_id}/report.html?framework=atlas",
    ]
    for url in urls:
        assert client.get(url, headers=outsider).status_code == 403, url
        assert client.get(url, headers=viewer_hdr).status_code == 200, url
        assert client.get(url, headers=OWNER).status_code == 200, url
        assert client.get(url.replace(eng_id, "eng_missing"), headers=OWNER).status_code == 404
    # A viewer's export is audited like an owner's.
    assert any(d.get("framework") == "atlas" for d in _audit_details(eng, eng_id))


def test_a_closed_engagement_still_exports_a_filtered_report(client):
    eng_id = _engagement_with_findings(client, "closed")
    assert client.post(f"/api/engagements/{eng_id}/close", headers=OWNER).status_code == 200
    r = client.get(
        f"/api/engagements/{eng_id}/report", params={"framework": "atlas"}, headers=OWNER
    )
    assert r.status_code == 200 and r.json()["summary"]["total"] == 2
    csv_r = client.get(f"/api/engagements/{eng_id}/report/frameworks.csv", headers=OWNER)
    assert csv_r.status_code == 200
