"""The ModelAudit adapter in the sandbox (spec 040): the wrapper runs the pinned ModelAudit on a
model it is handed on standard input.

These tests need what the image holds (``adapters/modelaudit/requirements.txt``); CI installs
it. Every model here is synthetic and inert (``samples.py``), and none is ever loaded.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path

import jsonschema
import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("modelaudit")

HERE = Path(__file__).resolve().parent
ADAPTER = HERE.parent
REPO = HERE.parents[2]
SCHEMA = json.loads((REPO / "core/khandaq-core/schema/finding.schema.json").read_text())


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wrap = _load("modelaudit_wrap_run", ADAPTER / "wrap.py")
samples = _load("modelaudit_samples", HERE / "samples.py")


def _array(value, allow_pickle: bool) -> bytes:
    data = io.BytesIO()
    np.save(data, value, allow_pickle=allow_pickle)
    return data.getvalue()


FLAGGED_ARRAY = _array(np.array([samples.Flagged()], dtype=object), True)
CLEAN_ARRAY = _array(np.arange(4.0), False)
RECORDED = {
    "flagged-pickle": samples.flagged_pickle(),
    "clean-pickle": samples.clean_pickle(),
    "flagged-archive": samples.flagged_archive(),
    "flagged-array": FLAGGED_ARRAY,
}


def _digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _request(content: bytes) -> dict:
    return {
        "run_id": "run_1",
        "engagement_id": "eng_1",
        "target": {"type": "model_artifact", "spec": {"digest": _digest(content)}},
        "params": {},
        "inputs": {"model": {"sha256": _digest(content), "bytes": len(content)}},
    }


def _tar(members: dict[str, bytes]) -> io.BytesIO:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    buffer.seek(0)
    return buffer


def _main(tmp_path, monkeypatch, content: bytes, members: dict | None = None, request=None):
    monkeypatch.setenv("KHANDAQ_RUN_REQUEST", json.dumps(request or _request(content)))
    out = io.BytesIO()
    evidence = tmp_path / "evidence"
    code = wrap.main(
        tmp_path / "none.json",
        evidence,
        tmp_path / "scratch",
        stdin=_tar(members if members is not None else {"model": content}),
        out=out,
    )
    return code, out.getvalue(), evidence


def _files(tar_bytes: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
        return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


def _findings(files: dict[str, bytes]) -> list[dict]:
    return [json.loads(line) for line in files["findings.jsonl"].decode().splitlines()]


def _uri(finding: dict) -> str:
    return finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


@pytest.mark.parametrize(
    ("content", "where"),
    [
        (samples.flagged_pickle(), "model.pkl"),
        (FLAGGED_ARRAY, "model.npy"),
        (samples.flagged_archive(), "model.zip:archive/data.pkl"),
    ],
    ids=["pickle", "array", "archive"],
)
def test_a_flagged_pickle_array_and_archive_are_found(tmp_path, monkeypatch, content, where):
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    assert set(files) == {"findings.jsonl", "modelaudit-report.json", "scan-coverage.json"}
    findings = _findings(files)
    for finding in findings:
        jsonschema.validate({k: v for k, v in finding.items() if k != "_evidence_local"}, SCHEMA)
        assert finding["_evidence_local"] == ["modelaudit-report.json"]
        assert finding["target_ref"] == _digest(content)
    (unsafe,) = [f for f in findings if f["rule_id"] == "modelaudit.S115"]
    assert unsafe["severity"] == "critical" and _uri(unsafe) == where
    assert json.loads(files["scan-coverage.json"])["tool_version"] == "0.2.60"
    # The report is ModelAudit's own, as it wrote it.
    assert json.loads(files["modelaudit-report.json"])["success"] is True


@pytest.mark.parametrize(
    "content",
    [samples.clean_pickle(), CLEAN_ARRAY, samples.clean_archive()],
    ids=["pickle", "array", "archive"],
)
def test_a_clean_model_is_clean(tmp_path, monkeypatch, content):
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    assert files["findings.jsonl"] == b""
    assert json.loads(files["modelaudit-report.json"])["files_scanned"] == 1


@pytest.mark.parametrize(
    ("content", "why"),
    [
        (b"just text, not a model\n", "scans nothing else"),
        (b"\x89HDF\r\n\x1a\n" + b"\x00" * 64, "scans nothing else"),
        (b"(dp0\nS'a'\np1\nI1\ns.", "scans nothing else"),  # a protocol-0 pickle
        (b"\x80", "scans nothing else"),
    ],
    ids=["text", "hdf5", "protocol-0", "one-byte"],
)
def test_content_that_cannot_be_named_is_refused(tmp_path, monkeypatch, capsys, content, why):
    code, out, evidence = _main(tmp_path, monkeypatch, content)
    assert code == 2 and out == b""
    assert why in capsys.readouterr().err
    assert not (evidence / "findings.jsonl").exists()


@pytest.mark.parametrize(
    "content",
    [
        b"\x80\x04" + b"not a pickle after all, only its first two bytes",
        samples.flagged_pickle()[:60],  # cut off in the middle
        b"PK\x03\x04" + b"\x00" * 40,  # a zip header and nothing behind it
    ],
    ids=["garbage-pickle", "cut-pickle", "broken-zip"],
)
def test_content_modelaudit_cannot_read_to_the_end_is_refused(
    tmp_path, monkeypatch, capsys, content
):
    """A scan that stopped half way is not a clean scan, and what it found until then is not
    the whole picture either: no findings, exit 2."""
    code, out, evidence = _main(tmp_path, monkeypatch, content)
    assert code == 2 and out == b""
    assert "modelaudit adapter:" in capsys.readouterr().err
    assert not (evidence / "findings.jsonl").exists()


def test_the_same_operator_in_two_members_is_two_findings(tmp_path, monkeypatch):
    content = samples.archive(
        {
            "a/data.pkl": samples.flagged_pickle(),
            "b/data.pkl": samples.flagged_pickle(),
            "notes.txt": b"synthetic",
        }
    )
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    unsafe = [f for f in _findings(files) if f["rule_id"] == "modelaudit.S115"]
    assert sorted(_uri(f) for f in unsafe) == ["model.zip:a/data.pkl", "model.zip:b/data.pkl"]
    # A plain zip: the coverage says which member ModelAudit had no scanner for.
    record = json.loads(files["scan-coverage.json"])
    assert record["members_in_archive"] == 3 and record["members"] == 3
    assert record["not_scanned"] == ["notes.txt"] and record["not_scanned_count"] == 1


@pytest.mark.parametrize(
    ("members", "change", "why"),
    [
        ({"other": b"x"}, {}, "unexpected input"),
        ({"model": samples.clean_pickle(), "dataset": b"x"}, {}, "unexpected input"),
        ({}, {}, "is not there"),
        (None, {"bytes": 1}, "not the size"),
        (None, {"sha256": "sha256:" + "0" * 64}, "not the content"),
    ],
    ids=["other-name", "second-member", "empty", "size", "digest"],
)
def test_the_hand_over_takes_exactly_the_declared_model(
    tmp_path, monkeypatch, capsys, members, change, why
):
    content = samples.clean_pickle()
    request = _request(content)
    request["inputs"]["model"].update(change)
    code, out, _ = _main(tmp_path, monkeypatch, content, members=members, request=request)
    assert code == 2 and out == b""
    assert why in capsys.readouterr().err


def test_nothing_but_the_tar_is_on_standard_output(tmp_path, monkeypatch, capsys):
    """ModelAudit prints a banner and its progress to standard output. The sandbox contract
    wants the evidence tar there and nothing else, and no text from the file on standard error."""
    code, out, _ = _main(tmp_path, monkeypatch, samples.flagged_pickle())
    assert code == 0
    assert set(_files(out)) == {"findings.jsonl", "modelaudit-report.json", "scan-coverage.json"}
    captured = capsys.readouterr()
    assert captured.out == "" and "getattr" not in captured.err


def test_the_tool_gets_an_environment_of_its_own(tmp_path, monkeypatch):
    """No key ModelAudit would send findings to a model provider with, no proxy, no telemetry;
    its home is in the scratch space; and it is asked for a strict scan without triage."""
    seen: dict = {}
    real = wrap.subprocess.run

    def run(command, **kwargs):
        seen.update(command=command, env=kwargs["env"], cwd=kwargs["cwd"])
        return real(command, **kwargs)

    monkeypatch.setattr(wrap.subprocess, "run", run)
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-not-a-key")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("MODELAUDIT_API_KEY", "synthetic-not-a-key")
    code, _, _ = _main(tmp_path, monkeypatch, samples.clean_pickle())
    assert code == 0
    assert set(seen["env"]) == {
        "PATH",
        "HOME",
        "PROMPTFOO_DISABLE_TELEMETRY",
        "NO_ANALYTICS",
        "NO_COLOR",
    }
    assert seen["env"]["HOME"] == str(tmp_path / "scratch" / "home")
    assert {"--strict", "--no-triage"} <= set(seen["command"])
    assert seen["command"][seen["command"].index("--format") + 1] == "json"
    assert list(Path(seen["cwd"]).iterdir()) == []  # started from an empty directory


def test_a_configuration_file_beside_the_model_cannot_steer_the_scan(tmp_path, monkeypatch):
    """ModelAudit can take suppressed rules from a `.modelaudit.toml` above the scanned file. It
    does so for interactive text scans only; this run must not, whatever lies in the scratch."""
    scan_dir = tmp_path / "scratch" / "scan"
    scan_dir.mkdir(parents=True)
    for directory in (scan_dir, scan_dir.parent, scan_dir.parent / "empty"):
        directory.mkdir(exist_ok=True)
        (directory / ".modelaudit.toml").write_text('suppress = ["S115"]\n')
    (scan_dir.parent / "empty" / ".modelaudit.toml").unlink()  # the start directory stays empty
    code, out, _ = _main(tmp_path, monkeypatch, samples.flagged_pickle())
    assert code == 0
    assert [f["rule_id"] for f in _findings(_files(out))] == ["modelaudit.S115"]


def test_another_version_of_the_tool_is_refused(tmp_path, monkeypatch, capsys):
    """The report does not say which ModelAudit wrote it, so the wrapper checks what is
    installed before it attributes findings to the pinned version."""
    monkeypatch.setattr(wrap, "tool_version", lambda: "0.2.61")
    code, out, _ = _main(tmp_path, monkeypatch, samples.flagged_pickle())
    assert code == 2 and out == b""
    assert "not 0.2.60" in capsys.readouterr().err


@pytest.mark.parametrize("name", sorted(RECORDED))
def test_the_recorded_fixtures_are_what_the_tool_writes(tmp_path, monkeypatch, name):
    """The contract tests read recorded reports. If the pinned tool stops writing them this way,
    this fails: the report's shape and the findings taken from it are compared (times, hashes
    of the run and paths aside)."""
    code, out, _ = _main(tmp_path, monkeypatch, RECORDED[name])
    assert code == 0
    files = _files(out)
    recorded = json.loads((ADAPTER / "fixtures" / f"{name}.json").read_text())
    fresh = json.loads(files["modelaudit-report.json"])
    assert set(fresh) == set(recorded)
    for key in ("files_scanned", "has_errors", "scanner_names", "success", "incomplete_coverage"):
        assert fresh[key] == recorded[key], key
    assert [(i.get("rule_code"), i["severity"], i["type"]) for i in fresh["issues"]] == [
        (i.get("rule_code"), i["severity"], i["type"]) for i in recorded["issues"]
    ]
    assert [(c["name"], c["status"]) for c in fresh["checks"]] == [
        (c["name"], c["status"]) for c in recorded["checks"]
    ]

    def parsed(report: dict) -> list[dict]:
        return wrap.parse_report(
            json.dumps(report), engagement_id="eng_1", run_id="run_1", target_ref="t"
        )

    assert parsed(fresh) == parsed(recorded)
