"""The ModelScan adapter in the sandbox (spec 036): the wrapper runs the pinned ModelScan on a
model it is handed on standard input.

These tests need what the image holds (``adapters/modelscan/requirements.txt``); CI installs it.
Every model here is synthetic and inert (``samples.py``), and none is ever loaded.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import warnings
import zipfile
from pathlib import Path

import jsonschema
import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("modelscan")

HERE = Path(__file__).resolve().parent
ADAPTER = HERE.parent
REPO = HERE.parents[2]
SCHEMA = json.loads((REPO / "core/khandaq-core/schema/finding.schema.json").read_text())


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wrap = _load("modelscan_wrap_run", ADAPTER / "wrap.py")
samples = _load("modelscan_samples", HERE / "samples.py")


def _array(value, allow_pickle: bool) -> bytes:
    data = io.BytesIO()
    np.save(data, value, allow_pickle=allow_pickle)
    return data.getvalue()


FLAGGED_ARRAY = _array(np.array([samples.Flagged()], dtype=object), True)
CLEAN_ARRAY = _array(np.arange(4.0), False)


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


@pytest.mark.parametrize(
    ("content", "scanned_as", "where"),
    [
        (samples.flagged_pickle(), "model.pkl", "model.pkl"),
        (FLAGGED_ARRAY, "model.npy", "model.npy"),
        (samples.flagged_archive(), "model.zip", "model.zip:archive/data.pkl"),
        # An .npz is a zip of arrays: its members are scanned as arrays.
        (samples.archive({"x.npy": FLAGGED_ARRAY, "y.npy": CLEAN_ARRAY}), "model.zip", "x.npy"),
    ],
)
def test_a_flagged_pickle_array_and_archive_are_found(
    tmp_path, monkeypatch, content, scanned_as, where
):
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    assert set(files) == {"modelscan-report.json", "scan-coverage.json", "findings.jsonl"}
    (finding,) = [json.loads(line) for line in files["findings.jsonl"].splitlines()]
    jsonschema.validate({k: v for k, v in finding.items() if k != "_evidence_local"}, SCHEMA)
    assert finding["severity"] == "critical" and finding["target_ref"] == _digest(content)
    assert "builtins.getattr" in finding["title"] and where in finding["title"]
    assert finding["_evidence_local"] == ["modelscan-report.json"]
    assert json.loads(files["scan-coverage.json"])["scanned_as"] == scanned_as
    assert json.loads(files["modelscan-report.json"])["summary"]["modelscan_version"] == "0.8.8"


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
    # Clean because it was scanned, and the evidence says what was.
    assert json.loads(files["scan-coverage.json"])["scanned"]


@pytest.mark.parametrize(
    ("content", "why"),
    [
        (b"", "scans nothing else"),
        (b"just some text\n", "scans nothing else"),
        # A protocol-0 pickle is text; so is much that is not a pickle. Neither is guessed at.
        (b"(dp0\nVhook\np1\ncbuiltins\ngetattr\np2\n.", "scans nothing else"),
        (b".", "scans nothing else"),  # a lone STOP opcode would "scan clean" as a pickle
        (b"GGUF\x03\x00\x00\x00" + b"\x00" * 32, "scans nothing else"),
        (b"\x89HDF\r\n\x1a\n" + b"\x00" * 32, "HDF5"),
    ],
)
def test_content_that_cannot_be_named_is_refused(tmp_path, monkeypatch, capsys, content, why):
    code, out, evidence = _main(tmp_path, monkeypatch, content)
    assert code == 2 and out == b""
    assert why in capsys.readouterr().err
    assert not (evidence / "findings.jsonl").exists()


@pytest.mark.parametrize(
    "content",
    [
        samples.flagged_pickle()[:-6],  # cut off: ModelScan reports a parsing error
        b"\x80\x04" + b"\xff" * 20,  # opens like a pickle, is not one
        samples.archive({}),  # an archive with nothing in it
        samples.archive({"readme.txt": b"no model here\n"}),  # nothing ModelScan has a scanner for
        # A flagged pickle under a member name ModelScan passes over: nothing was scanned, and
        # that must not read as clean.
        samples.archive({"archive/blob": samples.flagged_pickle()}),
        samples.archive({"inner.zip": samples.flagged_archive()}),  # nested: not supported
    ],
    ids=["truncated", "garbage", "empty-zip", "text-zip", "hidden-member", "nested-zip"],
)
def test_content_modelscan_cannot_scan_is_refused(tmp_path, monkeypatch, capsys, content):
    code, out, evidence = _main(tmp_path, monkeypatch, content)
    captured = capsys.readouterr()
    assert code == 2 and out == b""
    assert "modelscan adapter:" in captured.err and "Traceback" not in captured.err
    assert not (evidence / "findings.jsonl").exists()


def test_an_archive_records_what_was_not_scanned(tmp_path, monkeypatch):
    """ModelScan scans the members it has a scanner for. A flagged pickle beside a scanned clean
    one, under a name it passes over, is not found: that is the tool's limit, and the coverage
    file is where a reader sees it."""
    content = samples.archive(
        {
            "archive/data.pkl": samples.clean_pickle(),
            "archive/hidden": samples.flagged_pickle(),
            "archive/data/0": b"\x00" * 8,
            "a\nb.bin": b"x",
        }
    )
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    assert files["findings.jsonl"] == b""
    assert json.loads(files["scan-coverage.json"]) == {
        "scanned_as": "model.zip",
        "bytes": len(content),
        "scanned": ["model.zip:archive/data.pkl"],
        "members": 4,
        "not_scanned_count": 3,
        "not_scanned": ["archive/hidden", "archive/data/0", "a?b.bin"],
    }


def test_the_same_operator_in_two_members_is_two_findings(tmp_path, monkeypatch):
    """A finding is one operator in one file or archive member: the member is in its location,
    which the fingerprint is taken over, so two members do not collapse into one finding."""
    content = samples.archive(
        {"a/data.pkl": samples.flagged_pickle(), "b/data.pkl": samples.flagged_pickle()}
    )
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    findings = [json.loads(line) for line in _files(out)["findings.jsonl"].splitlines()]
    where = [f["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for f in findings]
    assert sorted(where) == ["model.zip:a/data.pkl", "model.zip:b/data.pkl"]
    assert {f["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for f in findings} == {
        "builtins.getattr"
    }


def test_an_archive_with_two_members_of_one_name_is_refused(tmp_path, monkeypatch, capsys):
    """ModelScan opens a member by its name, and a name opens the last member that has it. A
    flagged pickle in front of a clean one of the same name would be reported as scanned and
    clean. Such an archive is refused before the tool runs."""
    data = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # zipfile warns about the duplicate name
        with zipfile.ZipFile(data, "w") as out:
            out.writestr("archive/data.pkl", samples.flagged_pickle())
            out.writestr("archive/data.pkl", samples.clean_pickle())
    code, out, _ = _main(tmp_path, monkeypatch, data.getvalue())
    assert code == 2 and out == b""
    assert "members of the same name" in capsys.readouterr().err
    # ModelScan reports `a//b.pkl` as `a/b.pkl`: two members it cannot tell apart in its report.
    alike = samples.archive({"a/b.pkl": samples.clean_pickle(), "a//b.pkl": samples.clean_pickle()})
    code, out, _ = _main(tmp_path, monkeypatch, alike)
    assert code == 2 and out == b""
    assert "members of the same name" in capsys.readouterr().err


def test_a_member_reported_under_a_tidied_name_counts_as_scanned(tmp_path, monkeypatch):
    """One member `a//b.pkl` is scanned and reported as `a/b.pkl`. The coverage compares under
    the reported name, so it is not listed as passed over; the finding is found."""
    content = samples.archive({"a//b.pkl": samples.flagged_pickle()})
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    files = _files(out)
    assert len(files["findings.jsonl"].splitlines()) == 1
    coverage = json.loads(files["scan-coverage.json"])
    assert coverage["scanned"] == ["model.zip:a/b.pkl"]
    assert coverage["members"] == 1 and coverage["not_scanned_count"] == 0


@pytest.mark.parametrize(
    ("members", "why"),
    [
        ({}, "is not there"),
        ({"model": samples.clean_pickle(), "extra": b"x"}, "unexpected input"),
        ({"dataset": samples.clean_pickle()}, "unexpected input"),
        ({"../model": samples.clean_pickle()}, "unexpected input"),
        ({"model": samples.clean_pickle() + b"\x00"}, "not the size"),
        ({"model": samples.clean_pickle()[:-1] + b"\x00"}, "not the content"),
    ],
)
def test_the_hand_over_takes_exactly_the_declared_model(
    tmp_path, monkeypatch, capsys, members, why
):
    code, out, _ = _main(tmp_path, monkeypatch, samples.clean_pickle(), members)
    assert code == 2 and out == b"" and why in capsys.readouterr().err
    assert not (tmp_path / "model").exists()  # nothing was written outside the scratch space

    # A request that declares another set of inputs (the ART shape) is not this adapter's.
    request = _request(samples.clean_pickle())
    request["inputs"]["dataset"] = request["inputs"]["model"]
    code, out, _ = _main(tmp_path, monkeypatch, samples.clean_pickle(), request=request)
    assert code == 2 and "one input 'model'" in capsys.readouterr().err


def test_nothing_but_the_tar_is_on_standard_output(tmp_path, monkeypatch, capsys):
    """Standard output is the evidence tar. With the real stream as the archive's destination it
    holds the tar from its first byte, whatever the tool or a library prints."""
    content = samples.flagged_pickle()
    monkeypatch.setenv("KHANDAQ_RUN_REQUEST", json.dumps(_request(content)))

    class RealStream:
        def __init__(self) -> None:
            self.buffer = io.BytesIO()

        def write(self, text: str) -> int:
            return self.buffer.write(text.encode())

        def flush(self) -> None:
            pass

    stream = RealStream()
    monkeypatch.setattr(wrap.sys, "stdout", stream)
    code = wrap.main(
        tmp_path / "none.json",
        tmp_path / "evidence",
        tmp_path / "scratch",
        stdin=_tar({"model": content}),
    )
    monkeypatch.undo()
    assert code == 0
    assert "findings.jsonl" in _files(stream.buffer.getvalue())


def test_a_settings_file_in_the_model_cannot_steer_the_scan(tmp_path, monkeypatch):
    """ModelScan reads ``./modelscan-settings.toml``. The scan runs from an empty directory, so
    an archive that carries a file of that name changes nothing."""
    content = samples.archive(
        {
            "modelscan-settings.toml": b"[scanners]\n",
            "archive/data.pkl": samples.flagged_pickle(),
        }
    )
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0 and _files(out)["findings.jsonl"] != b""
    assert list((tmp_path / "scratch" / "empty").iterdir()) == []


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("flagged-pickle", samples.flagged_pickle()),
        ("clean-pickle", samples.clean_pickle()),
        ("flagged-archive", samples.flagged_archive()),
    ],
)
def test_the_recorded_fixtures_are_what_the_tool_writes(tmp_path, monkeypatch, name, content):
    """The contract tests read recorded reports. This is the proof that the pinned tool still
    writes them: all but the time and the two machine paths."""
    code, out, _ = _main(tmp_path, monkeypatch, content)
    assert code == 0
    live = json.loads(_files(out)["modelscan-report.json"])
    recorded = json.loads((ADAPTER / "fixtures" / f"{name}.json").read_text())
    for report in (live, recorded):
        for key in ("timestamp", "input_path", "absolute_path"):
            assert report["summary"].pop(key)
    assert live == recorded
