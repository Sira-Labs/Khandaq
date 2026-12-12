#!/usr/bin/env python3
"""ModelScan adapter wrapper (spec 036).

Khandaq orchestrates ModelScan (Protect AI, Apache-2.0); it does not reimplement it (ADR-0001).
ModelScan reads a model file without loading it and reports the operators that would run if
someone did. This wrapper is handed one stored model on standard input (the spec-035 hand-over),
in a container without any network, calls the pinned ``modelscan`` command on it, and translates
ModelScan's own report into canonical Khandaq findings.

It never loads, unpickles or imports the model, and it contains no payload of its own. A scan
that did not happen is never reported as a clean scan: the parser is contract-tested against
reports recorded from the real tool, and every doubt about a report fails the run.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import IO

VERSION = "0.8.8"
PHASE = "08-supply-chain"
REPORT_NAME = "modelscan-report.json"
COVERAGE_NAME = "scan-coverage.json"
FINDINGS_NAME = "findings.jsonl"
RULE_ID = "modelscan.unsafe-operator"

# ModelScan's severities → canonical (the manifest's severity_table; ADR-0004).
SEVERITIES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
# Extends the core mapping table (ADR-0012): a model file that runs code when it is loaded.
FRAMEWORKS = [
    ("atlas", "AML.T0010"),
    ("atlas", "AML.T0011"),
    ("owasp-llm-2025", "LLM03"),
    ("nist-ai-rmf", "MEASURE-2.7"),
]
# The one input, and how many of an archive's unscanned members are named in the coverage file.
INPUT_NAME = "model"
MAX_NAMED_MEMBERS = 200
_SHOWN = re.compile(r"[^A-Za-z0-9_.\-]")
_SHOWN_PATH = re.compile(r"[^A-Za-z0-9_.\-/:]")


class ReportError(ValueError):
    """ModelScan's report cannot be trusted as a complete account of a scan. The wrapper exits
    non-zero rather than emit findings, or none, that would read as the whole picture."""


class RequestError(ValueError):
    """The request or the handed-over model cannot be turned into a scan."""


def shown(text: object, limit: int = 100) -> str:
    """Text that comes from the scanned file, made safe to show: a bounded length and a small
    alphabet. An operator name is whatever the file's author wrote."""
    return _SHOWN.sub("?", str(text))[:limit]


def shown_path(text: object, limit: int = 200) -> str:
    """The same for the name of an archive member, which may also hold ``/`` and ``:``."""
    return _SHOWN_PATH.sub("?", str(text))[:limit]


def _digest(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()


def _finding(issue: object, n: int, *, engagement_id: str, run_id: str, target_ref: str) -> dict:
    if not isinstance(issue, dict):
        raise ReportError(f"issue {n} is not an object")
    level = issue.get("severity")
    if level not in SEVERITIES:
        raise ReportError(f"issue {n}: unknown severity {shown(level)!r}")
    operator, module = issue.get("operator"), issue.get("module")
    source = issue.get("source")
    for name, value in (("operator", operator), ("module", module), ("source", source)):
        if not isinstance(value, str) or not value.strip():
            raise ReportError(f"issue {n} has no {name}")
    where = shown_path(source, 120)
    qualified = f"{shown(module)}.{shown(operator)}"
    return {
        "schema": "khandaq.finding/2",
        "engagement_id": engagement_id,
        "run_id": run_id,
        "rule_id": RULE_ID,
        "title": f"ModelScan: loading this model would call {qualified} (in {where})"[:200],
        "severity": SEVERITIES[level],
        # The operator is in the file. Whether it is malicious is the assessor's judgement.
        "confidence": "confirmed",
        "source": {"tool": "modelscan", "version": VERSION, "native_severity": level},
        "target_ref": target_ref,
        # The file or archive member is part of the finding's identity (the fingerprint is taken
        # over the locations): the same operator in two members is two findings, each of which
        # can be fixed, accepted and tracked on its own. The shown names are cleaned and cut, so
        # two can look alike; the digests of the names as ModelScan gave them keep them apart.
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": shown_path(source, 500),
                        "properties": {"nameSha256": _digest(source)},
                    }
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": qualified,
                        # As a JSON array: no separator that a name could contain itself.
                        "properties": {"nameSha256": _digest(json.dumps([module, operator]))},
                    }
                ],
            }
        ],
        "x-khandaq": {
            "phase": PHASE,
            "mappings": [{"framework": f, "id": i} for f, i in FRAMEWORKS],
            "evidence": [],
            "subject": subject(source, module, operator),
        },
    }


def subject(member: str, module: str, name: str) -> dict:
    """What the finding is about, in a form that is the same for every scanner that reports an
    import (spec 041): the member and the imported name, by digest. It is outside the locations,
    so it is not part of the fingerprint; the comparison of two scanners goes by it."""
    return {
        "kind": "unsafe-import",
        "member_sha256": _digest(member),
        "name_sha256": _digest(json.dumps([module, name])),
    }


def scanned_files(report: dict) -> list[str]:
    """The files and archive members the report says ModelScan scanned."""
    summary = report.get("summary")
    scanned = summary.get("scanned") if isinstance(summary, dict) else None
    files = scanned.get("scanned_files", []) if isinstance(scanned, dict) else None
    if not isinstance(files, list) or not all(isinstance(name, str) for name in files):
        raise ReportError("the report does not say what was scanned")
    return files


def parse_report(text: str, *, engagement_id: str, run_id: str, target_ref: str) -> list[dict]:
    """Translate a ModelScan JSON report into canonical findings, one per reported issue.

    Fails closed (spec 036 §3): a report that is not JSON, is from another ModelScan version,
    lists an error, scanned nothing, contradicts its own counts, or holds a malformed issue
    raises ReportError. An empty list therefore means: scanned, and nothing on the list found.
    """
    try:
        report = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportError(f"the report is not JSON (truncated?): {exc}") from exc
    if not isinstance(report, dict) or not isinstance(report.get("summary"), dict):
        raise ReportError("the report has no summary")
    summary = report["summary"]
    if summary.get("modelscan_version") != VERSION:
        version = shown(summary.get("modelscan_version"), 40)
        raise ReportError(f"the report is from ModelScan {version!r}, not {VERSION}")
    errors = report.get("errors")
    if not isinstance(errors, list):
        raise ReportError("the report has no error list")
    if errors:
        kinds = sorted(
            {shown(e.get("category"), 40) if isinstance(e, dict) else "?" for e in errors}
        )
        raise ReportError(f"ModelScan reported {len(errors)} error(s): {', '.join(kinds)}")
    if not scanned_files(report):
        raise ReportError("ModelScan scanned nothing: it has no scanner for this file")
    issues = report.get("issues")
    if not isinstance(issues, list):
        raise ReportError("the report has no issue list")
    findings = [
        _finding(issue, n, engagement_id=engagement_id, run_id=run_id, target_ref=target_ref)
        for n, issue in enumerate(issues, start=1)
    ]
    if summary.get("total_issues") != len(issues):
        raise ReportError(
            f"the summary counts {shown(summary.get('total_issues'), 20)} issue(s), "
            f"the report lists {len(issues)}"
        )
    by_level = summary.get("total_issues_by_severity")
    counted = {level: 0 for level in SEVERITIES}
    for issue in issues:
        counted[issue["severity"]] += 1
    if by_level != counted:
        raise ReportError("the summary's counts by severity are not the issues' severities")
    return findings


def target_ref(request: dict) -> str:
    """The model artefact the findings are about: its digest, or its location without one."""
    spec = (request.get("target") or {}).get("spec") or {}
    for key in ("digest", "location"):
        value = spec.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "target"


def translate(request: dict, evidence: Path) -> int:
    """Translate the report in ``evidence`` into ``findings.jsonl``. Returns non-zero, and leaves
    no findings file, when the report is missing or cannot be trusted."""
    report = evidence / REPORT_NAME
    findings_file = evidence / FINDINGS_NAME
    findings_file.unlink(missing_ok=True)  # an earlier call's findings must not survive a refusal
    if not report.is_file():
        print(f"modelscan adapter: {report} is missing; ModelScan did not run", file=sys.stderr)
        return 2
    try:
        findings = parse_report(
            report.read_text(),
            engagement_id=request["engagement_id"],
            run_id=request["run_id"],
            target_ref=target_ref(request),
        )
    except ReportError as exc:
        print(f"modelscan adapter: refusing an untrustworthy report: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        finding["_evidence_local"] = [REPORT_NAME]
    findings_file.write_text("".join(json.dumps(f) + "\n" for f in findings))
    return 0


# --- The run (spec 036): the handed-over model, the pinned command, its report -----------------


def load_request(environ: dict[str, str], fallback: Path) -> dict:
    """The run request from ``KHANDAQ_RUN_REQUEST`` (the sandbox contract), else from a file."""
    raw = environ.get("KHANDAQ_RUN_REQUEST")
    if raw is None:
        if not fallback.is_file():
            raise RequestError("no run request: KHANDAQ_RUN_REQUEST is not set")
        raw = fallback.read_text()
    try:
        request = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RequestError(f"the run request is not JSON: {exc}") from exc
    if not isinstance(request, dict) or not isinstance(request.get("target"), dict):
        raise RequestError("the run request has no target")
    return request


def read_model(stream: IO[bytes], request: dict, scratch: Path) -> Path:
    """Unpack the hand-over tar: exactly the member ``model``, a regular file of the size and
    SHA-256 the request declares. Anything else is refused before a byte of it is looked at."""
    declared = request.get("inputs")
    if not isinstance(declared, dict) or set(declared) != {INPUT_NAME}:
        raise RequestError("the run request does not declare the one input 'model'")
    entry = declared[INPUT_NAME] if isinstance(declared[INPUT_NAME], dict) else {}
    scratch.mkdir(parents=True, exist_ok=True)
    path: Path | None = None
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                if member.name != INPUT_NAME or path is not None or not member.isfile():
                    raise RequestError("unexpected input in the hand-over")
                size = entry.get("bytes")
                if isinstance(size, bool) or not isinstance(size, int) or member.size != size:
                    raise RequestError("the model is not the size the request declares")
                source = tar.extractfile(member)
                if source is None:
                    raise RequestError("the model cannot be read")
                path = scratch / "handed-over"
                seen = hashlib.sha256()
                with open(path, "wb") as target:
                    while chunk := source.read(1024 * 1024):
                        seen.update(chunk)
                        target.write(chunk)
                if "sha256:" + seen.hexdigest() != entry.get("sha256"):
                    raise RequestError("the model is not the content the request declares")
    except tarfile.TarError as exc:
        raise RequestError(f"the inputs are not a tar archive: {type(exc).__name__}") from exc
    if path is None:
        raise RequestError("the input 'model' is not there")
    return path


def scan_name(path: Path) -> str:
    """The file name ModelScan is to see (spec 036 §1). ModelScan picks its scanner by name and
    skips a name it does not know without an error; the stored content has no name. So the name
    comes from the first bytes, and content that is none of these is refused: it must not be
    "scanned as a pickle" and come out clean."""
    with open(path, "rb") as f:
        head = f.read(8)
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "model.zip"
    if head[:6] == b"\x93NUMPY":
        return "model.npy"
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return "model.pkl"
    if head == b"\x89HDF\r\n\x1a\n":
        raise RequestError("an HDF5 (Keras) file needs scanners this image does not carry")
    raise RequestError(
        "the model is not a zip archive, a NumPy array file or a pickle of protocol 2 or newer; "
        "this adapter scans nothing else"
    )


def reported_as(archive_name: str, member: str) -> str:
    """The name under which ModelScan reports an archive member. It builds a path from
    ``<archive>:<member>``, which drops a doubled or trailing ``/`` and a ``/./`` (seen on the
    pinned tool): ``a//b.pkl`` is reported as ``a/b.pkl``."""
    return str(PurePosixPath(f"{archive_name}:{member}"))


def refuse_ambiguous_archive(model: Path) -> None:
    """Refuse a zip archive in which two members have the same name, or names that ModelScan
    reports as the same. It opens members by name, and a name opens the last member that has it:
    the earlier one would not be scanned, and the report (and the coverage taken from it) would
    say it was. And of two members reported under one name, nothing says which was meant."""
    try:
        with zipfile.ZipFile(model) as archive:
            names = [info.filename for info in archive.infolist()]
    except (zipfile.BadZipFile, OSError) as exc:
        raise RequestError(f"the archive cannot be read: {type(exc).__name__}") from exc
    if len({reported_as(model.name, name) for name in names}) != len(names):
        raise RequestError(
            "the archive has members of the same name; ModelScan would scan only one of them"
        )


def run_modelscan(model: Path, workdir: Path, report: Path) -> None:
    """Call the pinned tool's command on ``model`` and leave its JSON report at ``report``.

    Run from an empty directory: ModelScan reads ``./modelscan-settings.toml`` if there is one.
    Its exit codes 0 (no issue) and 1 (issues) are results; any other is a scan that failed.
    """
    workdir.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-m", "modelscan.cli", "--path", str(model)]
    command += ["--reporting-format", "json", "--output-file", str(report)]
    try:
        done = subprocess.run(  # noqa: S603 - a fixed command; the path is ours
            command, cwd=workdir, stdin=subprocess.DEVNULL, capture_output=True, check=False
        )
    except OSError as exc:
        raise RequestError(f"ModelScan could not be started: {type(exc).__name__}") from exc
    if done.returncode not in (0, 1):
        # Not its output: that can quote the file. The code says enough (3: nothing it can scan).
        raise RequestError(f"ModelScan did not complete the scan (exit {done.returncode})")
    if not report.is_file():
        raise RequestError("ModelScan wrote no report")


def coverage(model: Path, name: str, report_text: str) -> dict:
    """What the tool was handed and what it says it scanned (spec 036 §4). For an archive, the
    members ModelScan passed over are counted and named: a clean result does not cover them."""
    try:
        scanned = scanned_files(json.loads(report_text))
    except (json.JSONDecodeError, ReportError):
        scanned = []
    record: dict = {
        "scanned_as": name,
        "bytes": model.stat().st_size,
        "scanned": [shown_path(entry) for entry in scanned][:MAX_NAMED_MEMBERS],
    }
    if name.endswith(".zip"):
        try:
            with zipfile.ZipFile(model) as archive:
                members = [info.filename for info in archive.infolist() if not info.is_dir()]
        except (zipfile.BadZipFile, OSError):
            members = []
        # Compared under the name ModelScan reports; shown under the name in the archive.
        seen = set(scanned)
        missed = [member for member in members if reported_as(name, member) not in seen]
        record["members"] = len(members)
        record["not_scanned_count"] = len(missed)
        record["not_scanned"] = [shown_path(member) for member in missed][:MAX_NAMED_MEMBERS]
    return record


def scan(request: dict, handed_over: Path, scratch: Path, evidence: Path) -> None:
    """Name the model, run ModelScan on it, and put its report and the coverage in ``evidence``."""
    name = scan_name(handed_over)
    model = scratch / "scan" / name
    model.parent.mkdir(parents=True, exist_ok=True)
    handed_over.replace(model)
    if name.endswith(".zip"):
        refuse_ambiguous_archive(model)
    evidence.mkdir(parents=True, exist_ok=True)
    report = evidence / REPORT_NAME
    report.unlink(missing_ok=True)
    run_modelscan(model, scratch / "empty", report)
    record = coverage(model, name, report.read_text())
    (evidence / COVERAGE_NAME).write_text(json.dumps(record, indent=1) + "\n")


def write_tar(evidence: Path, out: IO[bytes]) -> None:
    """The sandbox output contract (spec 012): one uncompressed tar of ``evidence`` on stdout."""
    with tarfile.open(fileobj=out, mode="w|") as tar:
        for path in sorted(evidence.iterdir()):
            tar.add(path, arcname=path.name)


def main(
    request_path: Path = Path("/run-request.json"),
    evidence: Path = Path("/evidence"),
    scratch: Path = Path("/tmp/modelscan"),
    stdin: IO[bytes] | None = None,
    out: IO[bytes] | None = None,
) -> int:
    """Sandbox entrypoint: read the request and the model, run ModelScan, translate its report,
    and emit the evidence tar on standard output (only on success)."""
    # Standard output carries the evidence tar and nothing else.
    archive = out or sys.stdout.buffer
    source = stdin or sys.stdin.buffer
    with contextlib.redirect_stdout(sys.stderr):
        try:
            request = load_request(dict(os.environ), request_path)
            handed_over = read_model(source, request, scratch)
            scan(request, handed_over, scratch, evidence)
        except RequestError as exc:
            print(f"modelscan adapter: {exc}", file=sys.stderr)
            return 2
        code = translate(request, evidence)
    if code == 0:
        write_tar(evidence, archive)
    return code


if __name__ == "__main__":
    sys.exit(main())
