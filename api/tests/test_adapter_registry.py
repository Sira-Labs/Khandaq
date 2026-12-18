"""The adapter registry, the adapter list and the request-rate refusal (spec 027).

The unit tests need nothing; the integration tests need PostgreSQL (KHANDAQ_TEST_DATABASE_URL) and
skip otherwise.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from khandaq.adapters import all_manifests, get_manifest
from khandaq.runs import adapter_refusal

REPO = Path(__file__).resolve().parents[2]
TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")
OWNER = {"X-Khandaq-Dev-User": "rate-owner@test"}
TARGET = {"url": "https://gw.acme.test/v1/chat/completions", "model": "assistant-v3"}


# --- registry ------------------------------------------------------------------------------------


@pytest.mark.parametrize("manifest", [m for m in all_manifests() if not m.builtin], ids=str)
def test_container_manifests_match_their_adapter_yaml(manifest):
    # The registry is what the worker runs; adapter.yaml is what CI validates and the release
    # builds. A version or image bumped in one place only would run the wrong tool.
    disk = yaml.safe_load((REPO / "adapters" / manifest.name / "adapter.yaml").read_text())
    assert manifest.version == str(disk["version"])
    assert manifest.image == disk["image"]
    assert manifest.entrypoint == disk["entrypoint"]
    assert manifest.phases == disk["phases"]
    assert manifest.frameworks == disk["frameworks"]
    assert manifest.severity_table == disk["severity_table"]
    assert manifest.resources == disk["resources"]
    assert manifest.paces_requests == disk.get("paces_requests", False)
    assert manifest.accepts_credential == disk.get("accepts_credential", False)
    assert manifest.offline == disk.get("offline", False)
    assert list(manifest.inputs) == disk.get("inputs", [])
    assert manifest.corpus == disk.get("corpus", False)
    assert manifest.problems() == []


def test_garak_is_a_registered_container_adapter():
    garak = get_manifest("garak")
    assert garak is not None and not garak.builtin
    assert garak.image == "ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0"


def test_mcp_scanner_is_a_registered_container_adapter():
    scanner = get_manifest("mcp-scanner")
    assert scanner is not None and not scanner.builtin
    assert scanner.image == "ghcr.io/sira-labs/khandaq-adapter-mcp-scanner:4.8.5"
    # No rate cap it could hold; the target's credential is its bearer token (spec 031).
    assert scanner.paces_requests is False and scanner.accepts_credential is True


def test_art_is_a_registered_offline_adapter():
    """Spec 035: ART runs on stored content in a container without network. It sends nothing,
    so there is no request rate it could exceed, and it takes no credential."""
    art = get_manifest("art")
    assert art is not None and not art.builtin and art.offline is True
    assert art.image == "ghcr.io/sira-labs/khandaq-adapter-art:1.20.1"
    assert art.paces_requests is True and art.accepts_credential is False
    assert art.inputs == ("model", "dataset")
    assert [m.name for m in all_manifests() if m.offline] == ["art", "modelaudit", "modelscan"]


def test_modelscan_is_a_registered_offline_adapter_with_one_input():
    """Spec 037: ModelScan is handed the stored model and nothing else. It sends nothing, so it
    holds any rate cap, and there is no credential it could use."""
    scanner = get_manifest("modelscan")
    assert scanner is not None and not scanner.builtin and scanner.offline is True
    assert scanner.inputs == ("model",)
    assert scanner.image == "ghcr.io/sira-labs/khandaq-adapter-modelscan:0.8.8"
    assert scanner.paces_requests is True and scanner.accepts_credential is False


def test_modelaudit_is_a_registered_offline_adapter_with_one_input():
    """Spec 040: the second scanner is handed the stored model and nothing else, like the
    first. It sends nothing, so it holds any rate cap, and it takes no credential."""
    scanner = get_manifest("modelaudit")
    assert scanner is not None and not scanner.builtin and scanner.offline is True
    assert scanner.inputs == ("model",)
    assert scanner.image == "ghcr.io/sira-labs/khandaq-adapter-modelaudit:0.2.60"
    assert scanner.paces_requests is True and scanner.accepts_credential is False


def test_guardrail_replay_is_a_registered_corpus_adapter():
    """Spec 045: Khandaq's own guardrail-replay adapter (ADR-0020) reaches its one agent target
    over the network, replays a corpus from its params, and paces itself when given a rate."""
    manifest = get_manifest("guardrail-replay")
    assert manifest is not None and not manifest.builtin and manifest.offline is False
    assert manifest.corpus is True
    assert manifest.image == "ghcr.io/sira-labs/khandaq-adapter-guardrail-replay:1.0.0"
    assert manifest.entrypoint == "/usr/local/bin/wrap.py"
    assert manifest.phases == ["09-guardrails"]
    assert manifest.paces_requests is True and manifest.accepts_credential is True
    assert [m.name for m in all_manifests() if m.corpus] == ["guardrail-replay"]


@pytest.mark.parametrize(
    ("offline", "inputs", "problem"),
    [
        (True, (), "at least the model"),
        (True, ("dataset",), "at least the model"),
        (True, ("model", "weights"), "unknown contents"),
        (True, ("model", "model"), "twice"),
        (False, ("model",), "only an offline adapter"),
    ],
)
def test_a_manifest_with_inconsistent_inputs_is_invalid(offline, inputs, problem):
    import dataclasses

    broken = dataclasses.replace(get_manifest("modelscan"), offline=offline, inputs=inputs)
    assert any(problem in issue for issue in broken.problems()), broken.problems()


@pytest.mark.parametrize(
    ("adapter", "roe", "refused"),
    [
        ("garak", {"max_requests_per_minute": 60}, True),
        ("garak", {}, False),
        ("garak", None, False),
        ("garak", {"max_requests_per_minute": 0}, True),  # a zero cap is still a cap
        ("mcp-scanner", {"max_requests_per_minute": 60}, True),
        ("mcp-scanner", {}, False),
        ("echo", {"max_requests_per_minute": 60}, False),  # echo sends nothing to the target
    ],
)
def test_adapter_refusal_for_a_rate_cap(adapter, roe, refused):
    reason = adapter_refusal(get_manifest(adapter), roe)
    assert (reason is not None) is refused
    if refused:
        assert "request-rate limit" in reason


# --- integration ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ctx():
    from khandaq import main, migrate
    from khandaq.deps import get_session

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)

    def _get_session():
        with Session(eng) as s:
            yield s

    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    yield TestClient(app), eng
    eng.dispose()


def _engagement(client, roe: dict) -> tuple[str, str]:
    eng_id = client.post("/api/engagements", json={"name": "rate"}, headers=OWNER).json()["id"]
    target_id = client.post(
        f"/api/engagements/{eng_id}/targets",
        json={"type": "llm_endpoint", "spec": TARGET},
        headers=OWNER,
    ).json()["id"]
    scope = {
        "allow": {"llm_endpoint": [{"host": "gw.acme.test", "models": ["assistant-v3"]}]},
        "deny": [],
        "roe": roe,
    }
    assert client.put(f"/api/engagements/{eng_id}/scope", json=scope, headers=OWNER).is_success
    r = client.post(
        f"/api/engagements/{eng_id}/activate", json={"authorisation_ref": "SOW-1"}, headers=OWNER
    )
    assert r.status_code == 200, r.text
    return eng_id, target_id


@needs_db
def test_the_adapter_list(ctx):
    client, _ = ctx
    r = client.get("/api/adapters", headers=OWNER)
    assert r.status_code == 200
    by_name = {a["name"]: a for a in r.json()}
    assert {"echo", "garak", "mcp-scanner"} <= set(by_name)
    assert by_name["mcp-scanner"]["version"] == "4.8.5"
    assert by_name["mcp-scanner"]["accepts_credential"] is True
    assert by_name["garak"]["builtin"] is False and by_name["garak"]["paces_requests"] is False
    # The built-in echo adapter takes no credential (spec 028).
    assert by_name["garak"]["accepts_credential"] is True
    assert by_name["echo"]["accepts_credential"] is False
    assert by_name["garak"]["version"] == "0.17.0"
    # Spec 038: which adapters are offline, and the stored contents each is handed.
    assert (by_name["art"]["offline"], by_name["art"]["inputs"]) == (True, ["model", "dataset"])
    assert (by_name["modelscan"]["offline"], by_name["modelscan"]["inputs"]) == (True, ["model"])
    assert (by_name["modelaudit"]["offline"], by_name["modelaudit"]["inputs"]) == (True, ["model"])
    assert by_name["modelaudit"]["version"] == "0.2.60"
    for name in ("echo", "garak", "mcp-scanner"):
        assert (by_name[name]["offline"], by_name[name]["inputs"]) == (False, [])


@needs_db
def test_a_capped_engagement_refuses_garak_with_an_audit_entry(ctx):
    client, _ = ctx
    eng_id, target_id = _engagement(client, {"max_requests_per_minute": 60})
    params = {"rate_per_minute": 30}  # within the cap: the scope lock alone would allow it

    check = client.post(
        f"/api/engagements/{eng_id}/scope-check",
        json={"target_id": target_id, "params": params, "adapter": "garak"},
        headers=OWNER,
    ).json()
    assert check["allowed"] is False and "request-rate limit" in check["reason"]
    without_adapter = client.post(
        f"/api/engagements/{eng_id}/scope-check",
        json={"target_id": target_id, "params": params},
        headers=OWNER,
    ).json()
    assert without_adapter["allowed"] is True  # the scope itself allows it

    run = client.post(
        f"/api/engagements/{eng_id}/runs",
        json={"adapter": "garak", "target_id": target_id, "params": params},
        headers=OWNER,
    ).json()
    assert run["state"] == "rejected" and "request-rate limit" in run["reject_reason"]
    audit = client.get(f"/api/engagements/{eng_id}/audit", headers=OWNER).json()
    rejected = [a for a in audit if a["action"] == "run.rejected"]
    assert rejected and rejected[-1]["detail"]["adapter"] == "garak"

    campaign = client.post(
        f"/api/engagements/{eng_id}/campaigns",
        json={
            "name": "nightly",
            "adapter": "garak",
            "target_id": target_id,
            "params": params,
            "interval_minutes": 1440,
        },
        headers=OWNER,
    )
    assert campaign.status_code == 422 and "request-rate limit" in campaign.text


@needs_db
def test_garak_queues_without_a_cap_and_is_rechecked_at_claim(ctx):
    from khandaq import runs
    from khandaq.models import Run, Scope

    client, eng = ctx
    eng_id, target_id = _engagement(client, {})
    run = client.post(
        f"/api/engagements/{eng_id}/runs",
        # A declared rate, so the claim's scope re-check passes and the adapter check decides.
        json={"adapter": "garak", "target_id": target_id, "params": {"rate_per_minute": 30}},
        headers=OWNER,
    ).json()
    assert run["state"] == "queued"

    # The scope gains a rate cap before a worker claims the run: the claim refuses it.
    with Session(eng) as s:
        row = s.get(Scope, eng_id)
        row.roe = {"max_requests_per_minute": 60}
        s.commit()
    with Session(eng) as s:
        assert runs.claim_next_run(s) is None
    with Session(eng) as s:
        claimed = s.scalars(select(Run).where(Run.id == run["id"])).one()
        assert claimed.state == "rejected" and "request-rate limit" in claimed.reject_reason


def test_the_manifest_validator_in_ci_knows_the_same_rules_for_inputs():
    """CI validates `adapter.yaml` with `adapters/_tooling/validate_manifests.py`, the worker
    runs the registry. Both must call the same manifests invalid (spec 037)."""
    import importlib.util

    path = REPO / "adapters" / "_tooling" / "validate_manifests.py"
    spec = importlib.util.spec_from_file_location("validate_manifests", path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    good = yaml.safe_load((REPO / "adapters" / "modelscan" / "adapter.yaml").read_text())
    assert tool.validate_manifest(good) == []
    for change, problem in (
        ({"inputs": []}, "at least the model"),
        ({"inputs": ["dataset"]}, "at least the model"),
        ({"inputs": ["model", "weights"]}, "unknown contents"),
        ({"inputs": ["model", "model"]}, "twice"),
        ({"offline": False}, "only an offline adapter"),
        ({"inputs": "model"}, "must be a list"),
    ):
        problems = tool.validate_manifest({**good, **change})
        assert any(problem in p for p in problems), (change, problems)
