"""The engagement's AI-BOM (spec 044): the CycloneDX 1.7 document, assembled from stored rows."""

from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest
from fastapi import HTTPException

from khandaq import __version__
from khandaq import bom as bom_module
from khandaq.bom import SEVERITY_ORDER, assemble_bom
from khandaq.models import Engagement, Finding, Run, Target, TargetArtefact
from khandaq.routers.bom import get_bom

NOW = dt.datetime(2026, 12, 18, 6, 30, tzinfo=dt.UTC)
DIGEST_HEX = "ab" * 32
DIGEST = "sha256:" + DIGEST_HEX
OTHER_HEX = "cd" * 32
OTHER = "sha256:" + OTHER_HEX


def _engagement() -> Engagement:
    return Engagement(
        id="eng_0000000000000001",
        name="Acme pilot",
        client="Acme",
        owner_user_id="usr_1",
        state="active",
        authorisation_ref="SOW-7",
    )


def _target(tid: str, kind: str, spec: dict, *, minute: int = 0) -> Target:
    return Target(
        id=tid,
        engagement_id="eng_0000000000000001",
        type=kind,
        spec=spec,
        created_at=dt.datetime(2026, 12, 1, 9, minute, tzinfo=dt.UTC),
    )


def _artefact(tid: str, digest: str, size: int) -> TargetArtefact:
    return TargetArtefact(
        target_id=tid,
        engagement_id="eng_0000000000000001",
        sha256=digest,
        bytes=size,
        object_key=f"artefacts/eng_0000000000000001/{tid}/{digest[-64:]}",
        stored_by_user_id="usr_1",
    )


def _run(
    rid: str,
    adapter: str,
    *,
    version: str | None = "0.2.60",
    target: str | None = None,
    state: str = "succeeded",
) -> Run:
    return Run(
        id=rid,
        engagement_id="eng_0000000000000001",
        adapter=adapter,
        adapter_version=version,
        target_id=target,
        state=state,
        created_at=NOW,
    )


def _finding(
    fid: str,
    rid: str,
    *,
    severity: str = "high",
    status: str = "open",
    rule: str = "modelscan.unsafe-operator",
    title: str = "unsafe operator",
    mappings: list[dict] | None = None,
    also: list[str] | None = None,
    canonical: bool = True,
) -> Finding:
    xk: dict = {"mappings": mappings or [], "also_found_by": also or []}
    return Finding(
        id=fid,
        engagement_id="eng_0000000000000001",
        run_id=rid,
        fingerprint=f"fp-{fid}",
        canonical=canonical,
        rule_id=rule,
        title=title,
        severity=severity,
        confidence="firm",
        status=status,
        body={"x-khandaq": xk},
        created_at=NOW,
    )


def _build(targets=None, artefacts=None, runs=None, findings=None) -> dict:
    return assemble_bom(
        engagement=_engagement(),
        targets=targets if targets is not None else [],
        artefacts=artefacts or {},
        runs=runs if runs is not None else [],
        findings=findings if findings is not None else [],
        now=NOW,
    )


def _props(component: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def test_the_document_is_cyclonedx_17():
    doc = _build()
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.7"
    assert doc["version"] == 1
    assert doc["serialNumber"].startswith("urn:uuid:")
    uuid.UUID(doc["serialNumber"].removeprefix("urn:uuid:"))
    assert doc["metadata"]["timestamp"] == "2026-12-18T06:30:00Z"
    root = doc["metadata"]["component"]
    assert root["type"] == "application"
    assert root["bom-ref"] == "engagement:eng_0000000000000001"
    assert root["name"] == "Acme pilot"
    assert _props(root)["khandaq:engagement_id"] == "eng_0000000000000001"
    assert _props(root)["khandaq:engagement_state"] == "active"
    assert _props(root)["khandaq:client"] == "Acme"
    assert _props(root)["khandaq:authorisation_ref"] == "SOW-7"
    tools = doc["metadata"]["tools"]["components"]
    assert tools[0]["name"] == "khandaq" and tools[0]["type"] == "application"
    assert tools[0]["version"] == __version__
    assert doc["components"] == [] and doc["vulnerabilities"] == []


def test_a_stored_model_is_a_component_with_its_verified_hash():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST}, minute=1)
    doc = _build(targets=[model], artefacts={"tgt_model": _artefact("tgt_model", DIGEST, 2048)})
    (component,) = doc["components"]
    assert component["type"] == "machine-learning-model"
    assert component["bom-ref"] == "target:tgt_model"
    assert component["name"] == "tgt_model"
    assert component["hashes"] == [{"alg": "SHA-256", "content": DIGEST_HEX}]
    props = _props(component)
    assert props["khandaq:content_stored"] == "true"
    assert props["khandaq:content_bytes"] == "2048"
    assert props["khandaq:declared_digest"] == DIGEST
    assert props["khandaq:target_type"] == "model_artifact"


def test_a_declared_digest_without_content_is_not_a_hash():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    doc = _build(targets=[model])
    (component,) = doc["components"]
    assert "hashes" not in component
    props = _props(component)
    assert props["khandaq:content_stored"] == "false"
    assert props["khandaq:declared_digest"] == DIGEST
    assert "khandaq:content_bytes" not in props


def test_a_dataset_is_data_and_an_llm_endpoint_is_no_component():
    dataset = _target("tgt_data", "dataset", {"digest": OTHER, "location": "s3://acme/data"})
    endpoint = _target("tgt_llm", "llm_endpoint", {"base_url": "https://gw.acme.test/v1"})
    doc = _build(
        targets=[endpoint, dataset], artefacts={"tgt_data": _artefact("tgt_data", OTHER, 64)}
    )
    assert [c["bom-ref"] for c in doc["components"]] == ["target:tgt_data"]
    component = doc["components"][0]
    assert component["type"] == "data"
    assert component["hashes"] == [{"alg": "SHA-256", "content": OTHER_HEX}]
    assert _props(component)["khandaq:location"] == "s3://acme/data"
    assert _props(component)["khandaq:content_bytes"] == "64"


def test_succeeded_runs_name_the_tools_and_scanners():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    runs = [
        _run("run_2", "modelscan", version="0.8.8", target="tgt_model"),
        _run("run_1", "modelaudit", version="0.2.60", target="tgt_model"),
        _run("run_3", "modelaudit", version="0.2.60", target="tgt_model"),
        _run("run_4", "garak", version="0.17.0", target="tgt_model", state="failed"),
        _run("run_5", "echo", version=None, target=None),
    ]
    doc = _build(targets=[model], runs=runs)
    names = [(t["name"], t.get("version")) for t in doc["metadata"]["tools"]["components"]]
    assert names == [
        ("khandaq", __version__),
        ("khandaq-adapter-echo", None),
        ("khandaq-adapter-modelaudit", "0.2.60"),
        ("khandaq-adapter-modelscan", "0.8.8"),
    ]
    assert _props(doc["components"][0])["khandaq:scanned_by"] == (
        "modelaudit@0.2.60, modelscan@0.8.8"
    )


def test_findings_attach_to_their_component_or_the_engagement():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    endpoint = _target("tgt_llm", "llm_endpoint", {"host": "gw.acme.test"})
    runs = [
        _run("run_model", "modelscan", target="tgt_model"),
        _run("run_llm", "garak", target="tgt_llm"),
    ]
    findings = [
        _finding("fnd_model", "run_model", severity="critical", rule="modelscan.unsafe-operator"),
        _finding(
            "fnd_llm",
            "run_llm",
            severity="high",
            rule="garak.promptinject",
            title="prompt injection",
        ),
    ]
    doc = _build(targets=[model, endpoint], runs=runs, findings=findings)
    by_id = {v["id"]: v for v in doc["vulnerabilities"]}
    assert by_id["modelscan.unsafe-operator"]["affects"] == [{"ref": "target:tgt_model"}]
    assert by_id["garak.promptinject"]["affects"] == [{"ref": "engagement:eng_0000000000000001"}]
    model_v = by_id["modelscan.unsafe-operator"]
    assert model_v["bom-ref"] == "finding:fnd_model"
    assert model_v["source"] == {"name": "khandaq"}
    assert model_v["ratings"] == [{"severity": "critical"}]
    assert model_v["description"] == "unsafe operator"
    props = _props(model_v)
    assert props["khandaq:finding_id"] == "fnd_model"
    assert props["khandaq:finding_status"] == "open"
    assert props["khandaq:confidence"] == "firm"
    assert props["khandaq:rule_id"] == "modelscan.unsafe-operator"


def test_finding_properties_carry_its_mappings_and_sources():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    runs = [_run("run_model", "modelscan", target="tgt_model")]
    finding = _finding(
        "fnd_1",
        "run_model",
        title=None,
        rule="modelscan.unsafe-operator",
        mappings=[
            {"framework": "atlas", "id": "AML.T0010"},
            {"framework": "owasp-llm-2025", "id": "LLM03"},
        ],
        also=["modelaudit"],
    )
    doc = _build(targets=[model], runs=runs, findings=[finding])
    vuln = doc["vulnerabilities"][0]
    assert vuln["description"] == "modelscan.unsafe-operator"
    props = _props(vuln)
    assert props["khandaq:mappings"] == "atlas:AML.T0010, owasp-llm-2025:LLM03"
    assert props["khandaq:also_found_by"] == "modelaudit"


def test_analysis_state_follows_the_finding_status():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    runs = [_run("run_model", "modelscan", target="tgt_model")]
    expected = {
        "open": "in_triage",
        "triaged": "in_triage",
        "accepted_risk": "in_triage",
        "fixed": "resolved",
        "false_positive": "false_positive",
    }
    findings = [
        _finding(f"fnd_{status}", "run_model", status=status, rule=f"rule.{status}")
        for status in expected
    ]
    doc = _build(targets=[model], runs=runs, findings=findings)
    got = {v["id"]: v["analysis"]["state"] for v in doc["vulnerabilities"]}
    assert got == {f"rule.{status}": state for status, state in expected.items()}


def test_the_same_state_and_time_give_the_same_document():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    runs = [_run("run_model", "modelscan", target="tgt_model")]
    findings = [_finding("fnd_1", "run_model")]
    one = _build(targets=[model], runs=runs, findings=findings)
    two = _build(targets=[model], runs=runs, findings=findings)
    assert one == two
    later = assemble_bom(
        engagement=_engagement(),
        targets=[model],
        artefacts={},
        runs=runs,
        findings=findings,
        now=NOW.replace(second=1),
    )
    assert later["serialNumber"] != one["serialNumber"]
    assert later["metadata"]["timestamp"] != one["metadata"]["timestamp"]
    # Two exports in the same second are still two documents: the serial uses the full instant.
    within = assemble_bom(
        engagement=_engagement(),
        targets=[model],
        artefacts={},
        runs=runs,
        findings=findings,
        now=NOW.replace(microsecond=500_000),
    )
    assert within["metadata"]["timestamp"] == one["metadata"]["timestamp"]
    assert within["serialNumber"] != one["serialNumber"]


def test_targets_and_findings_are_ordered():
    first = _target("tgt_a", "model_artifact", {"digest": DIGEST}, minute=1)
    second = _target("tgt_b", "model_artifact", {"digest": OTHER}, minute=2)
    runs = [
        _run("r1", "modelscan", target="tgt_a"),
        _run("r2", "modelscan", target="tgt_b"),
    ]
    findings = [
        _finding("fnd_low", "r1", severity="low", rule="rule.low"),
        _finding("fnd_crit_b", "r1", severity="critical", rule="rule.crit_b"),
        _finding("fnd_crit_a", "r2", severity="critical", rule="rule.crit_a"),
        _finding("fnd_med", "r1", severity="medium", rule="rule.med"),
    ]
    doc = _build(targets=[second, first], runs=runs, findings=findings)
    assert [c["bom-ref"] for c in doc["components"]] == ["target:tgt_a", "target:tgt_b"]
    assert [v["id"] for v in doc["vulnerabilities"]] == [
        "rule.crit_a",
        "rule.crit_b",
        "rule.med",
        "rule.low",
    ]
    assert SEVERITY_ORDER == ["critical", "high", "medium", "low", "info"]


def test_non_canonical_findings_are_not_listed():
    model = _target("tgt_model", "model_artifact", {"digest": DIGEST})
    runs = [_run("run_model", "modelscan", target="tgt_model")]
    findings = [
        _finding("fnd_canonical", "run_model"),
        _finding("fnd_duplicate", "run_model", canonical=False),
    ]
    doc = _build(targets=[model], runs=runs, findings=findings)
    assert [v["bom-ref"] for v in doc["vulnerabilities"]] == ["finding:fnd_canonical"]


def test_a_location_carries_no_credentials():
    location = (
        "https://svc-account:synthetic-secret-token@storage.acme.test:9443/bucket/model.bin"
        "?X-Amz-Signature=abc123#part"
    )
    dataset = _target("tgt_data", "dataset", {"location": location})
    doc = _build(targets=[dataset])
    props = _props(doc["components"][0])
    assert props["khandaq:location"] == "https://storage.acme.test:9443/bucket/model.bin"
    text = json.dumps(doc)
    assert "synthetic-secret-token" not in text
    assert "X-Amz-Signature" not in text


def test_a_location_with_leading_space_or_tab_carries_no_credentials():
    # `urlsplit` strips leading controls and spaces and removes tabs: a location written so
    # must take the host-form branch and lose its password too (review of #114).
    cases = {
        " https://svc-account:synthetic-secret-token@storage.acme.test/model.bin": "https://storage.acme.test/model.bin",
        "\thttps://svc-account:synthetic-secret-token@storage.acme.test:9443/model.bin": "https://storage.acme.test:9443/model.bin",
        "ht\ttps://svc-account:synthetic-secret-token@storage.acme.test/model.bin": "https://storage.acme.test/model.bin",
    }
    targets = [_target(f"tgt_{i}", "dataset", {"location": loc}) for i, loc in enumerate(cases)]
    doc = _build(targets=targets)
    for component, expected in zip(doc["components"], cases.values(), strict=True):
        assert _props(component)["khandaq:location"] == expected
    text = json.dumps(doc)
    assert "synthetic-secret-token" not in text
    assert "svc-account" not in text


def test_a_malformed_location_is_left_out_instead_of_failing_the_export():
    # `location` is a free-form string and POST /targets accepts these (scope.validate_target
    # only requires a digest or a location): the export must not turn one into a 500 for the
    # whole engagement, and must not repeat the raw string either.
    bad = [
        "https://host:abc/model?sig=1",
        "https://[broken/model?sig=1",
        "https://host:99999/model?sig=1",
        # No query or fragment: these take the fast path unless the port is checked first.
        "https://host:abc/model",
        "https://[broken/model",
        "//host:99999/model",
    ]
    targets = [_target(f"tgt_{i}", "dataset", {"location": loc}) for i, loc in enumerate(bad)]
    doc = _build(targets=targets)
    assert len(doc["components"]) == len(bad)
    for component in doc["components"]:
        assert "khandaq:location" not in _props(component)
    text = json.dumps(doc)
    for loc in bad:
        assert loc not in text
    assert "sig=1" not in text


def test_a_plain_location_loses_its_query_and_fragment():
    plain = _target("tgt_plain", "dataset", {"location": "models/run.bin?X-Amz-Signature=abc#x"})
    file_url = _target("tgt_file", "dataset", {"location": "file:///srv/m.bin?token=x"})
    doc = _build(targets=[plain, file_url])
    props = {c["name"]: _props(c) for c in doc["components"]}
    assert props["tgt_plain"]["khandaq:location"] == "models/run.bin"
    assert props["tgt_file"]["khandaq:location"] == "file:///srv/m.bin"
    text = json.dumps(doc)
    assert "X-Amz-Signature" not in text and "token=x" not in text


def test_a_scheme_relative_location_loses_its_userinfo():
    location = "//user:pw@models.acme.test/p/model.bin?X-Amz-Signature=abc"
    doc = _build(targets=[_target("tgt_rel", "dataset", {"location": location})])
    props = _props(doc["components"][0])
    assert props["khandaq:location"] == "//models.acme.test/p/model.bin"
    text = json.dumps(doc)
    assert "user:pw" not in text and "X-Amz-Signature" not in text


def test_a_plain_location_loses_its_userinfo():
    # No scheme, no host: `urlsplit` reads "user:secret@host/path" as scheme "user" with the
    # password still in the path, so a plain location is cut at `userinfo@` as well.
    plain = _target("tgt_pw", "dataset", {"location": "user:secret@host/path?token=secret"})
    doc = _build(targets=[plain])
    props = _props(doc["components"][0])
    assert props["khandaq:location"] == "host/path"
    assert "secret" not in json.dumps(doc)
    assert bom_module._public_location("models/run.bin") == "models/run.bin"
    assert bom_module._public_location("https://storage.acme.test/m.bin") == (
        "https://storage.acme.test/m.bin"
    )


def test_a_plain_location_with_a_url_in_its_query_loses_its_userinfo():
    # A `://` inside the query does not make the location a URL: `urlsplit` would read the
    # userinfo as the scheme and keep the password. What makes a host is the `//` after the
    # scheme (RFC 3986), so this stays a plain location and is cut at `userinfo@`.
    location = "user:secret@host/path?next=https://example.test/model"
    doc = _build(targets=[_target("tgt_q", "dataset", {"location": location})])
    props = _props(doc["components"][0])
    assert props["khandaq:location"] == "host/path"
    assert "secret" not in json.dumps(doc)
    assert bom_module._public_location("s3://acme-bucket/run.bin") == "s3://acme-bucket/run.bin"


def test_a_vanished_engagement_is_a_404(monkeypatch):
    class _Engagement:
        id = "eng_0000000000000001"

    class _Access:
        session = object()
        user = None
        engagement = _Engagement()

    def _gone(*_args, **_kwargs):
        raise LookupError("engagement not found in snapshot")

    monkeypatch.setattr(bom_module, "build_bom", _gone)
    with pytest.raises(HTTPException) as raised:
        get_bom(_Access())  # type: ignore[arg-type]
    assert raised.value.status_code == 404
