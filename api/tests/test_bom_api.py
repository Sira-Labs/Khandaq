"""The AI-BOM export over stored state (spec 044), against Postgres.

Findings are stored through the run path with the ScannerRunner stand-in (as in spec 041).
Everything is synthetic.
"""

from __future__ import annotations

import hashlib
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
STRANGER = {"X-Khandaq-Dev-User": "stranger@test"}
VIEWER = {"X-Khandaq-Dev-User": "viewer@test"}
OCTET = {"Content-Type": "application/octet-stream"}
EVIDENCE_KEY = "synthetic-test-evidence-key-0123456789"
CREDENTIAL_KEY = "synthetic-credential-envelope-key-0123456789"
MODEL = b"synthetic model bytes \x00\x01 " * 40
DATASET = b"synthetic dataset bytes \x02\x03 " * 30
MODEL_DIGEST = "sha256:" + hashlib.sha256(MODEL).hexdigest()
DATASET_DIGEST = "sha256:" + hashlib.sha256(DATASET).hexdigest()


def _sha(text_: str) -> str:
    return hashlib.sha256(text_.encode()).hexdigest()


def scanner_finding(tool: str, module: str, name: str, *, severity="critical") -> dict:
    member = "model.zip:archive/data.pkl"
    rule = "modelscan.unsafe-operator" if tool == "modelscan" else "modelaudit.S115"
    logical = f"{module}.{name}"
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
                        "fullyQualifiedName": logical[:30],
                        "properties": {"nameSha256": _sha(logical)},
                    }
                ],
            }
        ],
        "x-khandaq": {
            "phase": "08-supply-chain",
            "mappings": [{"framework": "atlas", "id": "AML.T0010"}],
            "evidence": [],
            "subject": {
                "kind": "unsafe-import",
                "member_sha256": _sha(member),
                "name_sha256": _sha(f"{module}.{name}"),
            },
        },
    }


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
                    **finding,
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
                    "sha256": "sha256:" + hashlib.sha256(content).hexdigest(),
                    "bytes": len(content),
                    "redacted": False,
                    "content": content,
                }
            ],
            "findings": findings,
        }


class FailingRunner:
    def run(self, request, credential=None, inputs=None):
        raise RuntimeError("the scan did not complete")


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    from khandaq import main, migrate
    from khandaq import models as m
    from khandaq.deps import get_session
    from khandaq.settings import get_settings

    engine = create_engine(TEST_URL, future=True)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)

    def _get_session():
        with Session(engine) as s:
            try:
                yield s
            except Exception:
                s.rollback()
                raise

    settings = get_settings()
    names = ("evidence_dir", "evidence_key", "object_store_url", "credential_key")
    previous = {name: getattr(settings, name) for name in names}
    settings.evidence_dir = str(tmp_path_factory.mktemp("evidence"))
    settings.evidence_key = EVIDENCE_KEY
    settings.credential_key = CREDENTIAL_KEY
    settings.object_store_url = ""
    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    with Session(engine) as s:
        s.add(m.User(email="stranger@test", org_role="member"))
        s.add(m.User(email="viewer@test", org_role="member"))
        s.commit()
    yield TestClient(app), engine
    for name, value in previous.items():
        setattr(settings, name, value)
    engine.dispose()


def _engagement(client, db, name: str) -> dict:
    """An active engagement with a stored model, a stored dataset and an LLM endpoint."""
    eng_id = client.post("/api/engagements", json={"name": name}, headers=OWNER).json()["id"]

    def target(kind: str, spec: dict) -> str:
        r = client.post(
            f"/api/engagements/{eng_id}/targets", json={"type": kind, "spec": spec}, headers=OWNER
        )
        assert r.status_code == 201, r.text
        return r.json()["id"]

    ids = {
        "eng": eng_id,
        "model": target("model_artifact", {"digest": MODEL_DIGEST}),
        "dataset": target("dataset", {"digest": DATASET_DIGEST, "location": "s3://acme/data"}),
        "llm": target("llm_endpoint", {"base_url": "https://gw.acme.test/v1/chat"}),
    }
    for key, content in (("model", MODEL), ("dataset", DATASET)):
        r = client.put(
            f"/api/engagements/{eng_id}/targets/{ids[key]}/artefact",
            content=content,
            headers={**OWNER, **OCTET},
        )
        assert r.status_code == 201, r.text
    scope = {
        "allow": {
            "model_artifact": [{"digest": MODEL_DIGEST}],
            "dataset": [{"digest": DATASET_DIGEST}],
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
    with db.begin() as conn:
        viewer = conn.execute(text("SELECT id FROM users WHERE email = 'viewer@test'")).scalar_one()
        conn.execute(
            text(
                "INSERT INTO engagement_members (engagement_id, user_id, role) "
                "VALUES (:e, :u, 'viewer')"
            ),
            {"e": eng_id, "u": viewer},
        )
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
    runner = FailingRunner() if fail else ScannerRunner(findings)
    with Session(db) as session:
        assert runs.claim_next_run(session) == run_id
        state = runs.execute_run(session, run_id, runner=runner).state
    assert state == ("failed" if fail else "succeeded")
    return run_id


def _echo(client, ids: dict) -> str:
    r = client.post(
        f"/api/engagements/{ids['eng']}/runs",
        json={"adapter": "echo", "target_id": ids["llm"]},
        headers=OWNER,
    )
    assert r.status_code == 201 and r.json()["state"] == "succeeded", r.text
    return r.json()["id"]


def _bom(client, ids: dict, headers=OWNER):
    return client.get(f"/api/engagements/{ids['eng']}/bom", headers=headers)


def _props(item: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in item.get("properties", [])}


def test_bom_of_an_engagement(env):
    client, db = env
    ids = _engagement(client, db, "bom")
    _scan(client, db, ids, "modelaudit", [scanner_finding("modelaudit", "builtins", "getattr")])
    _scan(client, db, ids, "modelscan", [], fail=True)  # a failed run names no tool
    _echo(client, ids)

    r = _bom(client, ids)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    doc = r.json()
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.7"
    assert doc["metadata"]["component"]["name"] == "bom"
    tools = [t["name"] for t in doc["metadata"]["tools"]["components"]]
    assert "khandaq" in tools
    assert "khandaq-adapter-modelaudit" in tools and "khandaq-adapter-echo" in tools
    assert "khandaq-adapter-modelscan" not in tools

    components = {c["bom-ref"]: c for c in doc["components"]}
    assert set(components) == {f"target:{ids['model']}", f"target:{ids['dataset']}"}
    model = components[f"target:{ids['model']}"]
    assert model["type"] == "machine-learning-model"
    assert model["hashes"] == [{"alg": "SHA-256", "content": MODEL_DIGEST.removeprefix("sha256:")}]
    assert _props(model)["khandaq:content_stored"] == "true"
    assert _props(model)["khandaq:content_bytes"] == str(len(MODEL))
    assert _props(model)["khandaq:scanned_by"].startswith("modelaudit@")
    dataset = components[f"target:{ids['dataset']}"]
    assert dataset["type"] == "data"
    assert dataset["hashes"] == [
        {"alg": "SHA-256", "content": DATASET_DIGEST.removeprefix("sha256:")}
    ]
    assert _props(dataset)["khandaq:location"] == "s3://acme/data"

    vulnerabilities = {v["id"]: v for v in doc["vulnerabilities"]}
    scan_v = vulnerabilities["modelaudit.S115"]
    assert scan_v["affects"] == [{"ref": f"target:{ids['model']}"}]
    assert scan_v["ratings"] == [{"severity": "critical"}]
    assert _props(scan_v)["khandaq:mappings"] == (
        "atlas:AML.T0010, atlas:AML.T0011, nist-ai-rmf:MEASURE-2.7, owasp-llm-2025:LLM03"
    )
    echo_vs = [v for v in doc["vulnerabilities"] if v["id"] != "modelaudit.S115"]
    assert echo_vs and all(v["affects"] == [{"ref": f"engagement:{ids['eng']}"}] for v in echo_vs)
    # The document carries no stored content.
    assert MODEL.decode("latin-1")[:20] not in r.text
    assert DATASET.decode("latin-1")[:20] not in r.text


def test_bom_export_is_audited_once(env):
    client, db = env
    ids = _engagement(client, db, "bom audited")
    _scan(client, db, ids, "modelaudit", [scanner_finding("modelaudit", "os", "popen")])
    doc = _bom(client, ids).json()
    from khandaq import models as m

    with Session(db) as s:
        rows = s.scalars(
            select(m.AuditLog).where(
                m.AuditLog.engagement_id == ids["eng"], m.AuditLog.action == "bom.exported"
            )
        ).all()
    assert len(rows) == 1
    assert rows[0].detail == {
        "spec_version": "1.7",
        "components": len(doc["components"]),
        "vulnerabilities": len(doc["vulnerabilities"]),
    }


def test_bom_is_read_only(env):
    client, db = env
    ids = _engagement(client, db, "bom read only")
    _scan(client, db, ids, "modelaudit", [scanner_finding("modelaudit", "os", "popen")])
    _echo(client, ids)

    def counts() -> dict[str, int]:
        with db.connect() as conn:
            return {
                table: conn.execute(
                    text(f"SELECT count(*) FROM {table} WHERE engagement_id = :e"),
                    {"e": ids["eng"]},
                ).scalar_one()
                for table in ("audit_log", "findings", "runs", "evidence", "ledger_entries")
            }

    def findings() -> list:
        with db.connect() as conn:
            return list(
                conn.execute(
                    text(
                        "SELECT id, fingerprint, canonical, status FROM findings "
                        "WHERE engagement_id = :e ORDER BY id"
                    ),
                    {"e": ids["eng"]},
                ).all()
            )

    before_counts, before_findings = counts(), findings()
    assert _bom(client, ids).status_code == 200
    after_counts, after_findings = counts(), findings()
    assert after_findings == before_findings
    assert {k: after_counts[k] for k in after_counts if k != "audit_log"} == {
        k: before_counts[k] for k in before_counts if k != "audit_log"
    }
    assert after_counts["audit_log"] == before_counts["audit_log"] + 1


def test_bom_access_and_media_type(env):
    client, db = env
    ids = _engagement(client, db, "bom access")
    assert _bom(client, {"eng": ids["eng"]}, headers=VIEWER).status_code == 200
    assert _bom(client, ids, headers=STRANGER).status_code == 403
    r = client.get("/api/engagements/eng_unknown/bom", headers=OWNER)
    assert r.status_code == 404
    r = _bom(client, ids)
    assert r.headers["content-type"] == "application/vnd.cyclonedx+json"


def test_bom_lists_a_deduplicated_finding_once(env):
    client, db = env
    ids = _engagement(client, db, "bom dedup")
    finding = scanner_finding("modelaudit", "builtins", "eval")
    _scan(client, db, ids, "modelaudit", [finding])
    _scan(client, db, ids, "modelaudit", [finding])  # a second sighting: a non-canonical row

    with db.connect() as conn:
        canonical = list(
            conn.execute(
                text("SELECT canonical FROM findings WHERE engagement_id = :e"),
                {"e": ids["eng"]},
            ).scalars()
        )
    assert sorted(canonical) == [False, True]

    doc = _bom(client, ids).json()
    listed = [v for v in doc["vulnerabilities"] if v["id"] == "modelaudit.S115"]
    assert len(listed) == 1
    assert listed[0]["affects"] == [{"ref": f"target:{ids['model']}"}]


def test_bom_carries_no_target_credential(env):
    client, db = env
    ids = _engagement(client, db, "bom credential")
    secret = "synthetic-bom-target-secret-7f3a9c"
    r = client.put(
        f"/api/engagements/{ids['eng']}/targets/{ids['llm']}/credential",
        json={"value": secret},
        headers=OWNER,
    )
    assert r.status_code == 200, r.text
    _scan(client, db, ids, "modelaudit", [scanner_finding("modelaudit", "os", "popen")])

    r = _bom(client, ids)
    assert r.status_code == 200, r.text
    assert secret not in r.text
    assert EVIDENCE_KEY not in r.text
    assert MODEL.decode("latin-1")[:20] not in r.text


def test_bom_fails_closed_when_the_audit_write_fails(env, monkeypatch):
    client, db = env
    ids = _engagement(client, db, "bom audit fails")
    from khandaq import audit

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr(audit, "record", unavailable)
    with pytest.raises(RuntimeError, match="audit store unavailable"):
        _bom(client, ids)
