"""Contract test for the ModelScan adapter (spec 036).

The fixtures are reports the pinned ModelScan 0.8.8 wrote on synthetic, inert samples
(``samples.py``), recorded through the wrapper. Only the two path fields were replaced by the
container's paths. These tests need neither ModelScan nor the samples.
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

_spec = importlib.util.spec_from_file_location("modelscan_wrap", ADAPTER / "wrap.py")
wrap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrap)

DIGEST = "sha256:" + "ab" * 32
REQUEST = {
    "run_id": "run_1",
    "engagement_id": "eng_1",
    "target": {"type": "model_artifact", "spec": {"digest": DIGEST}},
}


def _fixture(name: str) -> dict:
    return json.loads((ADAPTER / "fixtures" / f"{name}.json").read_text())


def _parse(report: dict | str) -> list[dict]:
    text = report if isinstance(report, str) else json.dumps(report)
    return wrap.parse_report(text, engagement_id="eng_1", run_id="run_1", target_ref=DIGEST)


def test_operators_whose_names_look_alike_when_shown_stay_two_findings():
    """The same for the operator: its name is cut at 100 characters and cleaned for display, and
    the digest of module and operator as reported keeps two long names apart. The same pair
    twice is still one location."""
    report = copy.deepcopy(_fixture("flagged-pickle"))
    first = report["issues"][0]
    first["operator"] = "x" * 150 + "a"
    report["issues"] += [dict(first, operator="x" * 150 + "b"), dict(first)]
    report["summary"]["total_issues"] = 3
    report["summary"]["total_issues_by_severity"]["CRITICAL"] = 3
    one, other, again = (json.dumps(f["locations"], sort_keys=True) for f in _parse(report))
    assert one != other and one == again
    assert '"fullyQualifiedName": "builtins.' + "x" * 100 + '"' in one
    # A name may hold any character, a NUL too: where module ends and operator begins is part of
    # what is hashed, so moving the boundary gives another location.
    a, b = "unknown" + "x" * 101, "y" * 101
    report = copy.deepcopy(_fixture("flagged-pickle"))
    first = report["issues"][0]
    first["module"], first["operator"] = a, b + "\x00" + b
    report["issues"].append(dict(first, module=a + "\x00" + b, operator=b))
    report["summary"]["total_issues"] = 2
    report["summary"]["total_issues_by_severity"]["CRITICAL"] = 2
    one, other = (json.dumps(f["locations"], sort_keys=True) for f in _parse(report))
    assert one != other


def test_members_whose_names_look_alike_when_shown_stay_two_findings():
    """A member's name is cleaned and cut before it is shown. Two names that come out the same
    (a space and a `?`, or a difference past the cut) are still two members: the digest of the
    name as reported is part of the location, so their fingerprints differ."""
    long = "model.zip:" + "d/" * 300
    for one, other in (
        ("model.zip:a b/data.pkl", "model.zip:a?b/data.pkl"),
        (long + "x.pkl", long + "y.pkl"),
    ):
        report = copy.deepcopy(_fixture("flagged-archive"))
        second = dict(report["issues"][0], source=other)
        report["issues"][0]["source"] = one
        report["issues"].append(second)
        report["summary"]["total_issues"] = 2
        report["summary"]["total_issues_by_severity"]["CRITICAL"] = 2
        findings = _parse(report)
        locations = [json.dumps(f["locations"], sort_keys=True) for f in findings]
        shown = {f["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for f in findings}
        assert len(shown) == 1 and len(set(locations)) == 2


@pytest.mark.parametrize(
    ("name", "where"),
    [("flagged-pickle", "model.pkl"), ("flagged-archive", "model.zip:archive/data.pkl")],
)
def test_recorded_reports_become_schema_valid_findings(name, where):
    (finding,) = _parse(_fixture(name))
    jsonschema.validate(finding, SCHEMA)
    assert finding["rule_id"] == "modelscan.unsafe-operator"
    assert finding["severity"] == "critical" and finding["confidence"] == "confirmed"
    assert finding["source"] == {
        "tool": "modelscan",
        "version": "0.8.8",
        "native_severity": "CRITICAL",
    }
    assert finding["target_ref"] == DIGEST
    assert finding["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": where,
                    "properties": {"nameSha256": hashlib.sha256(where.encode()).hexdigest()},
                }
            },
            "logicalLocations": [
                {
                    "fullyQualifiedName": "builtins.getattr",
                    "properties": {
                        "nameSha256": hashlib.sha256(b'["builtins", "getattr"]').hexdigest()
                    },
                }
            ],
        }
    ]
    assert finding["title"] == (
        f"ModelScan: loading this model would call builtins.getattr (in {where})"
    )
    assert finding["x-khandaq"]["phase"] == "08-supply-chain"
    assert finding["x-khandaq"]["mappings"] == [
        {"framework": "atlas", "id": "AML.T0010"},
        {"framework": "atlas", "id": "AML.T0011"},
        {"framework": "owasp-llm-2025", "id": "LLM03"},
        {"framework": "nist-ai-rmf", "id": "MEASURE-2.7"},
    ]


def test_a_finding_names_its_subject():
    """Spec 041: what the finding is about, by digest, in a form another scanner can give too.
    It is outside the locations, so no fingerprint depends on it."""
    (finding,) = _parse(_fixture("flagged-archive"))
    assert finding["x-khandaq"]["subject"] == {
        "kind": "unsafe-import",
        "member_sha256": hashlib.sha256(b"model.zip:archive/data.pkl").hexdigest(),
        "name_sha256": hashlib.sha256(json.dumps(["builtins", "getattr"]).encode()).hexdigest(),
    }
    assert "subject" not in json.dumps(finding["locations"])
    jsonschema.validate(finding, SCHEMA)


def test_a_clean_report_has_no_findings():
    report = _fixture("clean-pickle")
    assert report["summary"]["scanned"]["scanned_files"] == ["model.pkl"]  # it was scanned
    assert _parse(report) == []


def _changed(**paths: object) -> dict:
    """The flagged report with values replaced; a key is a dotted path, ``None`` deletes."""
    report = copy.deepcopy(_fixture("flagged-pickle"))
    for path, value in paths.items():
        *parents, last = path.split("__")
        node = report
        for key in parents:
            node = node[int(key)] if isinstance(node, list) else node[key]
        if value is None:
            del node[last]
        else:
            node[last] = value
    return report


NOTHING_SCANNED = {"total_scanned": 0}
AN_ERROR = [{"category": "PICKLE_GENOPS", "description": "Parsing error", "source": "model.pkl"}]


@pytest.mark.parametrize(
    ("report", "why"),
    [
        ("{not json", "not JSON"),
        ("[]", "no summary"),
        (_changed(summary__modelscan_version="0.9.0"), "not 0.8.8"),
        (_changed(summary__modelscan_version=None), "not 0.8.8"),
        # A scan that did not happen is not a clean scan, with or without an error to show for it.
        (_changed(errors=AN_ERROR), "1 error(s): PICKLE_GENOPS"),
        (_changed(errors=None), "no error list"),
        (_changed(summary__scanned=NOTHING_SCANNED, issues=[], summary__total_issues=0), "nothing"),
        (_changed(summary__scanned=None), "what was scanned"),
        (_changed(summary__scanned__scanned_files=[]), "scanned nothing"),
        # The summary and the issues must tell one story.
        (_changed(summary__total_issues=0), "counts 0 issue(s)"),
        (_changed(issues=[]), "lists 0"),
        (_changed(issues=None), "no issue list"),
        (_changed(summary__total_issues_by_severity={"CRITICAL": 0}), "counts by severity"),
        (_changed(issues__0__severity="SEVERE"), "unknown severity"),
        (_changed(issues__0__operator=None), "no operator"),
        (_changed(issues__0__module=""), "no module"),
        (_changed(issues__0__source=None), "no source"),
        (_changed(issues=["getattr"]), "not an object"),
    ],
)
def test_reports_that_cannot_be_trusted_are_refused(report, why):
    with pytest.raises(wrap.ReportError, match=why.replace("(", r"\(").replace(")", r"\)")):
        _parse(report)


def test_text_from_the_file_is_bounded():
    """An operator name is whatever the file's author wrote: ModelScan reports every name under
    a module it lists as unsafe. It is shown in a small alphabet and at a bounded length."""
    hostile = "x" * 300 + "\n<script>alert(1)</script> `rm`"
    report = _changed(issues__0__operator=hostile, issues__0__source="model.zip:a\nb/c d.pkl")
    (finding,) = _parse(report)
    qualified = finding["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
    assert qualified == "builtins." + "x" * 100
    assert "\n" not in finding["title"] and "<" not in finding["title"]
    assert "model.zip:a?b/c?d.pkl" in finding["title"] and len(finding["title"]) <= 200
    jsonschema.validate(finding, SCHEMA)


def test_translate_writes_findings_or_exits_2(tmp_path, capsys):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    assert wrap.translate(REQUEST, evidence) == 2  # no report: ModelScan did not run
    assert "did not run" in capsys.readouterr().err

    (evidence / wrap.REPORT_NAME).write_text(json.dumps(_fixture("flagged-pickle")))
    assert wrap.translate(REQUEST, evidence) == 0
    (line,) = (evidence / "findings.jsonl").read_text().splitlines()
    finding = json.loads(line)
    assert finding["_evidence_local"] == ["modelscan-report.json"]
    assert finding["engagement_id"] == "eng_1" and finding["run_id"] == "run_1"

    # A report that is refused leaves no findings behind, not even the earlier call's.
    (evidence / wrap.REPORT_NAME).write_text(json.dumps(_changed(errors=AN_ERROR)))
    assert wrap.translate(REQUEST, evidence) == 2
    assert not (evidence / "findings.jsonl").exists()
    assert "untrustworthy" in capsys.readouterr().err

    (evidence / wrap.REPORT_NAME).write_text(json.dumps(_fixture("clean-pickle")))
    assert wrap.translate(REQUEST, evidence) == 0
    assert (evidence / "findings.jsonl").read_text() == ""  # scanned, nothing found


def test_the_manifest_matches_the_wrapper():
    manifest = yaml.safe_load((ADAPTER / "adapter.yaml").read_text())
    assert manifest["name"] == "modelscan" and manifest["version"] == wrap.VERSION
    assert manifest["image"].endswith(f":{wrap.VERSION}")
    assert manifest["phases"] == [wrap.PHASE]
    assert manifest["severity_table"] == wrap.SEVERITIES
    assert set(manifest["frameworks"]) == {framework for framework, _ in wrap.FRAMEWORKS}
    assert manifest["offline"] is True
    assert manifest["inputs"] == ["model"]  # what the wrapper takes from the hand-over (spec 037)
    pins = (ADAPTER / "requirements.txt").read_text().splitlines()
    assert f"modelscan=={wrap.VERSION}" in pins
    # Every requirement is pinned exactly (ADR-0001).
    assert all("==" in line for line in pins if line and not line.startswith("#"))
