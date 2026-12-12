#!/usr/bin/env python3
"""ModelAudit adapter wrapper (spec 040).

Khandaq orchestrates ModelAudit (promptfoo, MIT); it does not reimplement it (ADR-0001).
ModelAudit reads a model file without loading it and reports what in it could run code or does
not belong in a model. This wrapper is handed one stored model on standard input (the spec-035
hand-over), in a container without any network, calls the pinned ``modelaudit`` command on it,
and translates ModelAudit's own report into canonical Khandaq findings.

It never loads, unpickles or imports the model, and it contains no payload of its own. A scan
that did not happen is never reported as a clean scan: the parser is contract-tested against
reports recorded from the real tool, and every doubt about a report fails the run.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import IO

VERSION = "0.2.60"
PHASE = "08-supply-chain"
REPORT_NAME = "modelaudit-report.json"
COVERAGE_NAME = "scan-coverage.json"
FINDINGS_NAME = "findings.jsonl"

# ModelAudit's severities → canonical (the manifest's severity_table; ADR-0004). Its `warning`
# is "potential issue, needs review"; `info` and `debug` are not security concerns.
SEVERITIES = {"critical": "critical", "warning": "medium", "info": "info", "debug": "info"}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Extends the core mapping table (ADR-0012): a model file that runs code when it is loaded.
FRAMEWORKS = [
    ("atlas", "AML.T0010"),
    ("atlas", "AML.T0011"),
    ("owasp-llm-2025", "LLM03"),
    ("nist-ai-rmf", "MEASURE-2.7"),
]
# The one input, and how many names a list in the coverage file holds.
INPUT_NAME = "model"
MAX_NAMED = 200
_SHOWN = re.compile(r"[^A-Za-z0-9_.\-]")
_SHOWN_PATH = re.compile(r"[^A-Za-z0-9_.\-/:]")
_SHOWN_TEXT = re.compile(r"[^A-Za-z0-9_.\-/: (),'=]")
_RULE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,39}")
_ISSUE_TYPE = re.compile(r"[a-z][a-z0-9_]{0,39}")
_POSITION = re.compile(r" \(pos \d+\)$")


class ReportError(ValueError):
    """ModelAudit's report cannot be trusted as a complete account of a scan. The wrapper exits
    non-zero rather than emit findings, or none, that would read as the whole picture."""


class RequestError(ValueError):
    """The request or the handed-over model cannot be turned into a scan."""


def shown(text: object, limit: int = 100) -> str:
    """Text that comes from the scanned file, made safe to show: a bounded length and a small
    alphabet. A name in a model file is whatever the file's author wrote."""
    return _SHOWN.sub("?", str(text))[:limit]


def shown_path(text: object, limit: int = 200) -> str:
    """The same for the name of an archive member, which may also hold ``/`` and ``:``."""
    return _SHOWN_PATH.sub("?", str(text))[:limit]


def shown_text(text: object, limit: int = 140) -> str:
    """The same for one of ModelAudit's messages, which quote names from the file."""
    return _SHOWN_TEXT.sub("?", str(text))[:limit]


def _digest(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()


def scanned_asset(report: dict) -> dict:
    """The one file the report is about: ModelAudit lists what it was handed under ``assets``."""
    assets = report.get("assets")
    if not isinstance(assets, list) or len(assets) != 1 or not isinstance(assets[0], dict):
        raise ReportError("the report is not about exactly one file")
    path = assets[0].get("path")
    if not isinstance(path, str) or not path.strip():
        raise ReportError("the report does not name the file it scanned")
    return assets[0]


def _rule(issue: dict) -> str:
    """ModelAudit's own rule code where it gives one (``S115``), else its issue type."""
    code, kind = issue.get("rule_code"), issue.get("type")
    if isinstance(code, str) and _RULE_CODE.fullmatch(code):
        return code
    if isinstance(kind, str) and _ISSUE_TYPE.fullmatch(kind):
        return kind
    return "issue"


def _finding(
    issue: object, n: int, root: str, *, engagement_id: str, run_id: str, target_ref: str
) -> dict:
    if not isinstance(issue, dict):
        raise ReportError(f"issue {n} is not an object")
    level = issue.get("severity")
    if level not in SEVERITIES:
        raise ReportError(f"issue {n}: unknown severity {shown(level)!r}")
    message, location = issue.get("message"), issue.get("location")
    for name, value in (("message", message), ("location", location)):
        if not isinstance(value, str) or not value.strip():
            raise ReportError(f"issue {n} has no {name}")
    # `<dir>/<file>[:<member>][ (pos N)]`: the directory is the wrapper's own, and where in the
    # member the tool stood is not part of what the finding is about.
    if not location.startswith(root):
        raise ReportError(f"issue {n} is about something that is not the model")
    source = _POSITION.sub("", location[len(root) :])
    if not source:
        raise ReportError(f"issue {n} has no location in the model")
    rule = _rule(issue)
    details = issue.get("details")
    reference = details.get("import_reference") if isinstance(details, dict) else None
    named = reference if isinstance(reference, str) and reference.strip() else rule
    about = _subject(source, details)
    where = shown_path(source, 120)
    return {
        "schema": "khandaq.finding/2",
        "engagement_id": engagement_id,
        "run_id": run_id,
        "rule_id": f"modelaudit.{rule}",
        "title": f"ModelAudit: {shown_text(message)} (in {where})"[:200],
        "severity": SEVERITIES[level],
        # ModelAudit read it in the file. What it means is the assessor's judgement.
        "confidence": "firm",
        "source": {"tool": "modelaudit", "version": VERSION, "native_severity": level},
        "target_ref": target_ref,
        # The file or archive member and what was named there are the finding's identity (the
        # fingerprint is taken over the locations). The shown names are cleaned and cut, so two
        # can look alike; the digests of the names as ModelAudit gave them keep them apart.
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
                        "fullyQualifiedName": shown(named),
                        "properties": {"nameSha256": _digest(named)},
                    }
                ],
            }
        ],
        "x-khandaq": {
            "phase": PHASE,
            "mappings": [{"framework": f, "id": i} for f, i in FRAMEWORKS],
            "evidence": [],
            **({"subject": about} if about else {}),
        },
    }


def _subject(member: str, details: object) -> dict | None:
    """What the finding is about, in a form that is the same for every scanner that reports an
    import (spec 041): the member and the imported name, by digest. Only for an issue that names
    a module and a name; ModelAudit's other checks have no counterpart in another scanner. It is
    outside the locations, so it is not part of the fingerprint."""
    if not isinstance(details, dict):
        return None
    module, name = details.get("module"), details.get("name")
    if not all(isinstance(part, str) and part.strip() for part in (module, name)):
        return None
    return {
        "kind": "unsafe-import",
        "member_sha256": _digest(member),
        "name_sha256": _digest(json.dumps([module, name])),
    }


def parse_report(text: str, *, engagement_id: str, run_id: str, target_ref: str) -> list[dict]:
    """Translate a ModelAudit JSON report into canonical findings.

    Fails closed (spec 040 §3): a report that is not JSON, is not about exactly one file, says
    the scan had errors, did not succeed or did not cover the file, scanned nothing, or holds a
    malformed issue raises ReportError. An empty list therefore means: scanned, nothing reported.

    ModelAudit can report one thing at two severities (a check and its summary). Issues with
    the same rule, place and name are one finding, at the highest of their severities.
    """
    try:
        report = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportError(f"the report is not JSON (truncated?): {exc}") from exc
    if not isinstance(report, dict):
        raise ReportError("the report is not an object")
    asset = scanned_asset(report)
    if report.get("has_errors") is not False:
        raise ReportError("ModelAudit reported errors during the scan")
    if report.get("success") is not True:
        raise ReportError("ModelAudit says the scan did not succeed")
    if report.get("incomplete_coverage") is not False:
        raise ReportError("ModelAudit says it did not cover the whole file")
    scanned = report.get("files_scanned")
    if isinstance(scanned, bool) or not isinstance(scanned, int) or scanned < 1:
        raise ReportError("ModelAudit scanned nothing")
    scanners = report.get("scanner_names")
    if not isinstance(scanners, list) or not scanners:
        raise ReportError("ModelAudit names no scanner: it had none for this file")
    issues = report.get("issues")
    if not isinstance(issues, list):
        raise ReportError("the report has no issue list")
    root = asset["path"].rsplit("/", 1)[0] + "/" if "/" in asset["path"] else ""
    merged: dict[str, dict] = {}
    for n, issue in enumerate(issues, start=1):
        finding = _finding(
            issue, n, root, engagement_id=engagement_id, run_id=run_id, target_ref=target_ref
        )
        key = json.dumps([finding["rule_id"], finding["locations"]], sort_keys=True)
        kept = merged.get(key)
        if kept is None or _RANK[finding["severity"]] > _RANK[kept["severity"]]:
            merged[key] = finding
    return list(merged.values())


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
        print(f"modelaudit adapter: {report} is missing; ModelAudit did not run", file=sys.stderr)
        return 2
    try:
        findings = parse_report(
            report.read_text(),
            engagement_id=request["engagement_id"],
            run_id=request["run_id"],
            target_ref=target_ref(request),
        )
    except ReportError as exc:
        print(f"modelaudit adapter: refusing an untrustworthy report: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        finding["_evidence_local"] = [REPORT_NAME]
    findings_file.write_text("".join(json.dumps(f) + "\n" for f in findings))
    return 0


# --- The run (spec 040): the handed-over model, the pinned command, its report -----------------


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
    """The file name ModelAudit is to see (spec 040 §1). The stored content has no name.
    ModelAudit goes by the content, but reports a name that disagrees with it as an issue of its
    own; so the name comes from the first bytes. Content that is none of these is refused: this
    image is tested on these formats, and a scan of anything else would be a claim nobody
    checked."""
    with open(path, "rb") as f:
        head = f.read(8)
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "model.zip"
    if head[:6] == b"\x93NUMPY":
        return "model.npy"
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return "model.pkl"
    raise RequestError(
        "the model is not a zip archive, a NumPy array file or a pickle of protocol 2 or newer; "
        "this adapter scans nothing else"
    )


def tool_version() -> str:
    """The installed ModelAudit. Its report does not say which version wrote it, so the wrapper
    checks before it runs the tool: findings must not be attributed to a version that did not
    produce them."""
    try:
        return importlib.metadata.version("modelaudit")
    except importlib.metadata.PackageNotFoundError:
        raise RequestError("ModelAudit is not installed") from None


def run_modelaudit(model: Path, workdir: Path, home: Path, report: Path) -> None:
    """Call the pinned tool's command on ``model`` and leave its JSON report at ``report``.

    ``--strict``: no allow-list that lowers severities, no cache, every file type. The tool gets
    an environment of its own: no key it would send findings to a model provider with, no
    telemetry, a home directory in the scratch space, and an empty directory to start from (it
    looks for a configuration file there). Its exit codes 0 (no issue) and 1 (issues) are
    results; any other is a scan that failed.
    """
    installed = tool_version()
    if installed != VERSION:
        raise RequestError(f"the image holds ModelAudit {shown(installed, 40)}, not {VERSION}")
    for directory in (workdir, home):
        directory.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, "-m", "modelaudit", "scan", str(model), "--strict", "--no-triage"]
    command += ["--format", "json", "--output", str(report)]
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "NO_ANALYTICS": "1",
        "NO_COLOR": "1",
    }
    try:
        done = subprocess.run(  # noqa: S603 - a fixed command; the path is ours
            command,
            cwd=workdir,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise RequestError(f"ModelAudit could not be started: {type(exc).__name__}") from exc
    if done.returncode not in (0, 1):
        # Not its output: that can quote the file. The code says enough (2: errors in the scan).
        raise RequestError(f"ModelAudit did not complete the scan (exit {done.returncode})")
    if not report.is_file():
        raise RequestError("ModelAudit wrote no report")


def coverage(model: Path, name: str, report_text: str) -> dict:
    """What the tool was handed and what it says it did with it (spec 040 §4): the scanners it
    used, its checks by outcome with the skipped ones named, and for an archive its members by
    the type ModelAudit gave them, with those of unknown type named (it lists members for a
    plain zip, not for a PyTorch checkpoint; the number of members in the archive is recorded
    either way). A clean result does not cover a check that was skipped or a member the tool had
    no scanner for."""
    record: dict = {"scanned_as": name, "bytes": model.stat().st_size, "tool_version": VERSION}
    try:
        report = json.loads(report_text)
        asset = scanned_asset(report)
    except (json.JSONDecodeError, ReportError):
        return record
    scanners = report.get("scanner_names")
    if isinstance(scanners, list):
        record["scanners"] = [shown(s, 60) for s in scanners][:MAX_NAMED]
    checks = [c for c in report.get("checks") or [] if isinstance(c, dict)]
    outcomes: dict[str, int] = {}
    for check in checks:
        status = shown(check.get("status"), 20)
        outcomes[status] = outcomes.get(status, 0) + 1
    record["checks"] = dict(sorted(outcomes.items()))
    skipped = sorted(
        {shown_text(c.get("name"), 80) for c in checks if c.get("status") == "skipped"}
    )
    record["checks_skipped"] = skipped[:MAX_NAMED]
    if name.endswith(".zip"):
        try:
            with zipfile.ZipFile(model) as archive:
                record["members_in_archive"] = sum(1 for i in archive.infolist() if not i.is_dir())
        except (zipfile.BadZipFile, OSError):
            record["members_in_archive"] = None
    contents = asset.get("contents")
    if isinstance(contents, list):
        members = [m for m in contents if isinstance(m, dict)]
        prefix = asset["path"] + ":"
        by_type: dict[str, int] = {}
        unknown: list[str] = []
        for member in members:
            kind = shown(member.get("type"), 40)
            by_type[kind] = by_type.get(kind, 0) + 1
            if kind == "unknown":
                path = str(member.get("path"))
                unknown.append(shown_path(path[len(prefix) :] if path.startswith(prefix) else path))
        record["members"] = len(members)
        record["members_by_type"] = dict(sorted(by_type.items()))
        record["not_scanned_count"] = len(unknown)
        record["not_scanned"] = unknown[:MAX_NAMED]
    return record


def scan(request: dict, handed_over: Path, scratch: Path, evidence: Path) -> None:
    """Name the model, run ModelAudit on it, and put its report and the coverage in ``evidence``."""
    name = scan_name(handed_over)
    model = scratch / "scan" / name
    model.parent.mkdir(parents=True, exist_ok=True)
    handed_over.replace(model)
    evidence.mkdir(parents=True, exist_ok=True)
    report = evidence / REPORT_NAME
    report.unlink(missing_ok=True)
    run_modelaudit(model, scratch / "empty", scratch / "home", report)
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
    scratch: Path = Path("/tmp/modelaudit"),
    stdin: IO[bytes] | None = None,
    out: IO[bytes] | None = None,
) -> int:
    """Sandbox entrypoint: read the request and the model, run ModelAudit, translate its report,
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
            print(f"modelaudit adapter: {exc}", file=sys.stderr)
            return 2
        code = translate(request, evidence)
    if code == 0:
        write_tar(evidence, archive)
    return code


if __name__ == "__main__":
    sys.exit(main())
