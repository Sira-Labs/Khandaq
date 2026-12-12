"""Contract test for the ModelAudit adapter (spec 040).

The fixtures are reports the pinned ModelAudit 0.2.60 wrote on synthetic, inert samples
(``samples.py``), recorded through the wrapper at the container's paths and unchanged. These
tests need neither ModelAudit nor the samples.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest
import yaml

HERE = Path(__file__).resolve().parent
ADAPTER = HERE.parent
REPO = HERE.parents[2]
SCHEMA = json.loads((REPO / "core/khandaq-core/schema/finding.schema.json").read_text())

_spec = importlib.util.spec_from_file_location("modelaudit_wrap", ADAPTER / "wrap.py")
wrap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrap)

DIGEST = "sha256:" + "ab" * 32
REQUEST = {
    "run_id": "run_1",
    "engagement_id": "eng_1",
    "target": {"type": "model_artifact", "spec": {"digest": DIGEST}},
}
MAPPINGS = [
    {"framework": "atlas", "id": "AML.T0010"},
    {"framework": "atlas", "id": "AML.T0011"},
    {"framework": "owasp-llm-2025", "id": "LLM03"},
    {"framework": "nist-ai-rmf", "id": "MEASURE-2.7"},
]


def _fixture(name: str) -> dict:
    return json.loads((ADAPTER / "fixtures" / f"{name}.json").read_text())


def _parse(report: dict | str) -> list[dict]:
    text = report if isinstance(report, str) else json.dumps(report)
    return wrap.parse_report(text, engagement_id="eng_1", run_id="run_1", target_ref=DIGEST)


def _where(finding: dict) -> tuple[str, str]:
    location = finding["locations"][0]
    return (
        location["physicalLocation"]["artifactLocation"]["uri"],
        location["logicalLocations"][0]["fullyQualifiedName"],
    )


@pytest.mark.parametrize(
    ("name", "where"),
    [
        ("flagged-pickle", ("model.pkl", "builtins.getattr")),
        ("flagged-archive", ("model.zip:archive/data.pkl", "builtins.getattr")),
    ],
)
def test_recorded_reports_become_schema_valid_findings(name, where):
    findings = _parse(_fixture(name))
    assert len(findings) == 1
    (finding,) = findings
    jsonschema.validate(finding, SCHEMA)
    assert finding["rule_id"] == "modelaudit.S115"
    assert finding["severity"] == "critical" and finding["confidence"] == "firm"
    assert finding["source"] == {
        "tool": "modelaudit",
        "version": "0.2.60",
        "native_severity": "critical",
    }
    assert finding["target_ref"] == DIGEST
    assert _where(finding) == where
    assert finding["x-khandaq"]["mappings"] == MAPPINGS
    assert finding["x-khandaq"]["phase"] == "08-supply-chain"
    assert "builtins.getattr" in finding["title"] and where[0] in finding["title"]
    # The wrapper's own directory and the position in the file are not part of the finding.
    assert "/tmp" not in json.dumps(finding) and "pos " not in json.dumps(finding)


def test_every_severity_of_the_tool_has_a_place():
    """The array sample is reported at three of ModelAudit's levels, one issue without a rule
    code: `warning` is medium, `info` is info, and the issue type stands in for the code."""
    by_rule = {f["rule_id"]: f for f in _parse(_fixture("flagged-array"))}
    assert {rule: f["severity"] for rule, f in by_rule.items()} == {
        "modelaudit.S115": "critical",
        "modelaudit.NON_ALLOWLISTED_GLOBAL": "medium",
        "modelaudit.numpy_check": "info",
    }
    for finding in by_rule.values():
        jsonschema.validate(finding, SCHEMA)
    assert _where(by_rule["modelaudit.numpy_check"]) == ("model.npy", "numpy_check")


def test_a_clean_report_has_no_findings():
    report = _fixture("clean-pickle")
    assert report["issues"] == [] and report["files_scanned"] == 1
    assert _parse(report) == []


def test_one_thing_reported_twice_is_one_finding_at_the_higher_severity():
    """ModelAudit reports some things once as a check and once as its summary, at two levels
    (seen on the pinned tool). The same rule, place and name is one finding."""
    report = _fixture("flagged-pickle")
    first = report["issues"][0]
    report["issues"] = [dict(first, severity="info"), first, dict(first, severity="warning")]
    (finding,) = _parse(report)
    assert finding["severity"] == "critical"
    # Another member, or another name in the same member, is another finding.
    elsewhere = dict(first, location=first["location"].replace("model.pkl", "model.pkl:inner"))
    other = dict(first, details=dict(first["details"], import_reference="builtins.setattr"))
    report["issues"] = [first, elsewhere, other]
    assert len(_parse(report)) == 3


def test_names_that_look_alike_when_shown_stay_two_findings():
    report = _fixture("flagged-archive")
    first = report["issues"][0]
    root = first["location"].split(":archive/")[0]
    one = dict(first, location=f"{root}:{'d' * 600}/a.pkl")
    other = dict(first, location=f"{root}:{'d' * 600}/b.pkl")
    report["issues"] = [one, other]
    a, b = _parse(report)
    assert _where(a) == _where(b)  # cut at the same place
    assert json.dumps(a["locations"]) != json.dumps(b["locations"])  # the digests differ


def test_a_finding_names_its_subject():
    """Spec 041: what the finding is about, by digest, outside the locations."""
    (finding,) = _parse(_fixture("flagged-archive"))
    subject = finding["x-khandaq"]["subject"]
    assert subject == {
        "kind": "unsafe-import",
        "member_sha256": hashlib.sha256(b"model.zip:archive/data.pkl").hexdigest(),
        "name_sha256": hashlib.sha256(json.dumps(["builtins", "getattr"]).encode()).hexdigest(),
    }
    assert "subject" not in json.dumps(finding["locations"])
    jsonschema.validate(finding, SCHEMA)


def test_both_scanners_name_the_same_subject_for_the_same_import():
    """The comparison of the two scanners goes by the subject (spec 041). Both tools were run
    on the same synthetic samples; their recorded reports must give equal subjects."""
    spec = importlib.util.spec_from_file_location(
        "modelscan_wrap_for_subject", REPO / "adapters/modelscan/wrap.py"
    )
    modelscan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modelscan)
    for name in ("flagged-pickle", "flagged-archive"):
        theirs = modelscan.parse_report(
            (REPO / "adapters/modelscan/fixtures" / f"{name}.json").read_text(),
            engagement_id="eng_1",
            run_id="run_1",
            target_ref=DIGEST,
        )
        (ours,) = _parse(_fixture(name))
        assert [f["x-khandaq"]["subject"] for f in theirs] == [ours["x-khandaq"]["subject"]]
        # Two findings all the same: each tool keeps its own rule, location and fingerprint.
        assert theirs[0]["rule_id"] != ours["rule_id"]


def test_an_issue_without_a_module_and_name_has_no_subject():
    by_rule = {f["rule_id"]: f for f in _parse(_fixture("flagged-array"))}
    assert "subject" not in by_rule["modelaudit.numpy_check"]["x-khandaq"]
    assert "subject" in by_rule["modelaudit.S115"]["x-khandaq"]
    report = _fixture("flagged-pickle")
    report["issues"][0]["details"]["name"] = "  "
    assert "subject" not in _parse(report)[0]["x-khandaq"]
    report["issues"][0]["details"] = "text"
    assert "subject" not in _parse(report)[0]["x-khandaq"]


def _changed(name: str, **changes) -> dict:
    report = copy.deepcopy(_fixture(name))
    report.update(changes)
    return report


def _issue(**changes) -> dict:
    report = copy.deepcopy(_fixture("flagged-pickle"))
    for key, value in changes.items():
        if value is None:
            report["issues"][0].pop(key, None)
        else:
            report["issues"][0][key] = value
    return report


@pytest.mark.parametrize(
    ("report", "why"),
    [
        ("{not json", "not JSON"),
        ("[]", "not an object"),
        (_changed("clean-pickle", has_errors=True), "errors"),
        (_changed("clean-pickle", success=False), "did not succeed"),
        (_changed("clean-pickle", incomplete_coverage=True), "did not cover"),
        (_changed("clean-pickle", incomplete_coverage=None), "did not cover"),
        (_changed("clean-pickle", files_scanned=0), "scanned nothing"),
        (_changed("clean-pickle", files_scanned=True), "scanned nothing"),
        (_changed("clean-pickle", scanner_names=[]), "no scanner"),
        (_changed("clean-pickle", assets=[]), "exactly one file"),
        (_changed("clean-pickle", assets=[{"path": "a"}, {"path": "b"}]), "exactly one file"),
        (_changed("clean-pickle", assets=[{"type": "pickle"}]), "does not name the file"),
        (_changed("clean-pickle", issues=None), "no issue list"),
        (_issue(severity="catastrophic"), "unknown severity"),
        (_issue(severity=None), "unknown severity"),
        (_issue(message=""), "no message"),
        (_issue(location=None), "no location"),
        (_issue(location="/etc/passwd"), "not the model"),
        (_issue(location="/tmp/modelaudit/scan/"), "no location in the model"),
        (_changed("flagged-pickle", issues=["text"]), "not an object"),
    ],
)
def test_reports_that_cannot_be_trusted_are_refused(report, why):
    with pytest.raises(wrap.ReportError, match=why):
        _parse(report)


def test_text_from_the_file_is_bounded():
    report = _fixture("flagged-pickle")
    issue = report["issues"][0]
    issue["message"] = "Found <script>alert(1)</script>\n\x1b[31m" + "x" * 500
    issue["details"]["import_reference"] = "os.system\n; rm -rf /" + "y" * 300
    issue["rule_code"] = "S115\n<b>"
    issue["type"] = "pickle check!"
    (finding,) = _parse(report)
    text = json.dumps(finding)
    for unwanted in ("<", ">", "\\n", "\\u001b", ";"):
        assert unwanted not in text
    assert len(finding["title"]) <= 200
    assert len(_where(finding)[1]) == 100
    assert finding["rule_id"] == "modelaudit.issue"  # neither the code nor the type is usable


def test_translate_writes_findings_or_exits_2(tmp_path, capsys):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    assert wrap.translate(REQUEST, evidence) == 2  # no report: the tool did not run
    assert "did not run" in capsys.readouterr().err

    (evidence / wrap.REPORT_NAME).write_text(json.dumps(_fixture("flagged-pickle")))
    assert wrap.translate(REQUEST, evidence) == 0
    lines = (evidence / wrap.FINDINGS_NAME).read_text().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["_evidence_local"] == [wrap.REPORT_NAME]

    (evidence / wrap.REPORT_NAME).write_text(
        json.dumps(_changed("flagged-pickle", incomplete_coverage=True))
    )
    assert wrap.translate(REQUEST, evidence) == 2
    assert not (evidence / wrap.FINDINGS_NAME).exists()  # the earlier findings are gone
    err = capsys.readouterr().err
    assert "untrustworthy report" in err and "getattr" not in err


def test_the_coverage_names_what_a_clean_result_does_not_cover(tmp_path):
    model = tmp_path / "model.zip"
    model.write_bytes(b"not read: the coverage is taken from the report")
    report = _fixture("flagged-archive")
    record = wrap.coverage(model, "model.zip", json.dumps(report))
    assert record["scanners"] == ["pytorch_zip"] and record["tool_version"] == "0.2.60"
    assert record["checks"]["skipped"] == 5 and len(record["checks_skipped"]) == 5
    assert all("PyTorch Version Check" in name for name in record["checks_skipped"])
    assert record["members_in_archive"] is None  # this file is no archive

    # A plain zip: ModelAudit lists the members and the type it gave each.
    asset = report["assets"][0]
    asset["contents"] = [
        {"path": asset["path"] + ":a/data.pkl", "type": "pickle", "size": 1},
        {"path": asset["path"] + ":notes<b>.txt", "type": "unknown", "size": 1},
    ]
    record = wrap.coverage(model, "model.zip", json.dumps(report))
    assert record["members"] == 2
    assert record["members_by_type"] == {"pickle": 1, "unknown": 1}
    assert (record["not_scanned_count"], record["not_scanned"]) == (1, ["notes?b?.txt"])
    # A report that cannot be read still leaves a record of what was handed over.
    assert wrap.coverage(model, "model.zip", "{") == {
        "scanned_as": "model.zip",
        "bytes": model.stat().st_size,
        "tool_version": "0.2.60",
    }


def test_the_manifest_matches_the_wrapper():
    manifest = yaml.safe_load((ADAPTER / "adapter.yaml").read_text())
    assert manifest["name"] == "modelaudit"
    assert manifest["version"] == wrap.VERSION
    assert manifest["image"].endswith(f":{wrap.VERSION}")
    assert manifest["severity_table"] == wrap.SEVERITIES
    assert manifest["phases"] == [wrap.PHASE]
    assert manifest["offline"] is True and manifest["inputs"] == [wrap.INPUT_NAME]
    assert set(manifest["frameworks"]) == {framework for framework, _ in wrap.FRAMEWORKS}
    pins = (ADAPTER / "requirements.txt").read_text().splitlines()
    assert f"modelaudit=={wrap.VERSION}" in pins
    # Every line of the image's requirements is an exact pin.
    assert all("==" in line for line in pins if line and not line.startswith("#"))
