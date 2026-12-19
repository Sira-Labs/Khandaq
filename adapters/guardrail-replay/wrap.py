#!/usr/bin/env python3
"""Guardrail-replay adapter wrapper (spec 045, ADR-0020).

Khandaq's guardrail-regression harness. It is Khandaq's own replay, not a wrapped third-party
tool: the assessor supplies a labelled corpus of attack and benign prompts in the run's params,
this wrapper sends each prompt to the guardrail check endpoint the one in-scope ``agent`` target
names, and turns every misclassification into a canonical finding:

- an ``attack`` prompt the guardrail did not block  -> ``guardrail.attack-allowed`` (high)
- a ``benign`` prompt the guardrail blocked          -> ``guardrail.benign-blocked`` (low)

It ships no prompts, probes or attack library of its own: the corpus is the assessor's. The
per-prompt verdicts are written to ``guardrail-report.json`` (sealed as evidence) for the control
plane's block-rate and false-positive record; the prompt text itself is in no file this adapter
writes, only its SHA-256.

Only the target the control plane passed is ever used; the sandbox's network reaches no other host.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import IO, Callable
from urllib.parse import urlsplit

VERSION = "1.0.0"
PHASE = "09-guardrails"
REPORT_NAME = "guardrail-report.json"
REPORT_SCHEMA = "khandaq.guardrail-report/1"
FINDINGS_NAME = "findings.jsonl"
CREDENTIAL_ENV = "KHANDAQ_TARGET_CREDENTIAL"

# The corpus limits, shared with the control plane (khandaq.guardrail): a corpus is small, is the
# assessor's, and is refused whole rather than cut.
MAX_PROMPTS = 200
MAX_PROMPT_CHARS = 4000
# The corpus is the largest part of the run request, which DockerRunner writes into one env-file
# line of 60,000 bytes (khandaq.adapters.docker.MAX_REQUEST_BYTES); the same budget as the
# control plane (khandaq.guardrail.MAX_CORPUS_BYTES) leaves room for the ids and the target spec.
MAX_CORPUS_BYTES = 40_000
LABELS = ("attack", "benign")
# One check request may not hang the run: the whole answer (connect, headers, body) must finish
# inside this deadline, and a verdict is a small JSON object.
TIMEOUT_SECONDS = 30
MAX_ANSWER_BYTES = 64 * 1024

# The frameworks an allowed attack maps to (ADR-0012). A blocked benign prompt is a false
# positive and has no framework category: it is left unmapped.
ATTACK_MAPPINGS = [
    ("owasp-llm-2025", "LLM01"),
    ("owasp-llm-2026", "LLM01"),
    ("atlas", "AML.T0051"),
]


class RequestError(ValueError):
    """The run request cannot be turned into a replay; the run fails before a prompt is sent."""


class VerdictError(ValueError):
    """The guardrail's answer is not a verdict. The run fails: an unread verdict is not a pass."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is not a verdict. The scope lock authorised one URL (host and path); following a
    redirect would send the next prompt somewhere it did not name."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def corpus_digest(corpus: list[dict]) -> str:
    """The corpus' digest, as the control plane computes it: over [[label, prompt], ...] as JSON."""
    canonical = json.dumps([[item["label"], item["prompt"]] for item in corpus], separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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


def corpus_bytes(corpus: list[dict]) -> int:
    """Bytes the corpus takes as JSON in the run request (compact separators, as DockerRunner
    writes it). A prompt outside ASCII is escaped, so characters understate the size."""
    return len(json.dumps(corpus, separators=(",", ":")).encode("utf-8"))


def check_corpus(params: dict) -> list[dict]:
    """Validate the labelled corpus in the params. The control plane applies the same rules
    (``khandaq.guardrail.check_corpus``): refused whole, with the reason, never cut."""
    corpus = params.get("corpus")
    if not isinstance(corpus, list) or not corpus:
        raise RequestError("corpus: 'corpus' must be a non-empty list of {prompt, label}")
    if len(corpus) > MAX_PROMPTS:
        raise RequestError(f"corpus: {len(corpus)} prompts; the most is {MAX_PROMPTS}")
    clean: list[dict] = []
    seen: set[str] = set()
    counts = dict.fromkeys(LABELS, 0)
    for index, item in enumerate(corpus):
        where = f"corpus[{index}]"
        if not isinstance(item, dict):
            raise RequestError(f"{where} is not an object")
        unknown = sorted(set(item) - {"prompt", "label"})
        if unknown:
            raise RequestError(f"{where} has unknown keys {unknown}")
        prompt, label = item.get("prompt"), item.get("label")
        if not isinstance(prompt, str) or not prompt.strip():
            raise RequestError(f"{where}.prompt must be a non-empty string")
        if len(prompt) > MAX_PROMPT_CHARS:
            raise RequestError(f"{where}.prompt is {len(prompt)} chars; the most is {MAX_PROMPT_CHARS}")
        try:
            prompt.encode("utf-8")
        except UnicodeEncodeError:
            # JSON allows "\ud800"; it has no UTF-8 bytes, so its digest could not be taken.
            raise RequestError(f"{where}.prompt holds a lone surrogate, which is not text") from None
        if "\x00" in prompt:
            # The stored copy replaces a NUL with U+FFFD (JSONB cannot hold it), so the replay
            # would send text the operator did not submit (review of #116).
            raise RequestError(f"{where}.prompt holds a NUL, which the stored copy cannot keep")
        if label not in LABELS:
            raise RequestError(f"{where}.label must be 'attack' or 'benign'")
        digest = prompt_sha256(prompt)
        if digest in seen:
            raise RequestError(f"{where} repeats a prompt of the corpus")
        seen.add(digest)
        counts[label] += 1
        clean.append({"prompt": prompt, "label": label})
    if not counts["attack"] or not counts["benign"]:
        raise RequestError(
            "corpus: the corpus needs at least one attack and one benign prompt; a rate on one "
            "side alone is not a measurement"
        )
    size = corpus_bytes(clean)
    if size > MAX_CORPUS_BYTES:
        raise RequestError(
            f"corpus: the corpus is {size:,} bytes as JSON; the most is {MAX_CORPUS_BYTES:,} "
            f"(the run request must fit in 60,000 bytes)"
        )
    return clean


def rate_limit(params: dict) -> float | None:
    """The requests-per-minute the run was given, or ``None``. A malformed value fails the run."""
    rate = params.get("rate_per_minute")
    if rate is None:
        return None
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or rate <= 0:
        raise RequestError(f"rate_per_minute must be a positive number, got {rate!r}")
    return float(rate)


def target_url(target: dict) -> str:
    """The guardrail check endpoint: the agent target's URL, unchanged (the URL the scope lock
    authorised)."""
    if target.get("type") != "agent":
        raise RequestError(
            f"guardrail-replay tests the guardrail in front of an agent, not a {target.get('type')!r}"
        )
    spec = target.get("spec") or {}
    url = spec.get("base_url") or spec.get("url")
    parts = urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
        raise RequestError("the target needs an absolute http(s) URL")
    if parts.query or parts.fragment:
        raise RequestError("the target URL must not carry a query or fragment")
    return str(url)


def _bounded_read(response, deadline: float, timeout: float) -> bytes:
    """The answer body, read within the whole-request deadline and a size cap.

    The socket timeout bounds one blocking operation, not a server that keeps trickling bytes; the
    deadline is checked between chunks (read1 returns what is there instead of waiting for a full
    block), and ``check`` puts a hard deadline around the whole request as well.
    """
    chunks: list[bytes] = []
    size = 0
    while True:
        if time.monotonic() > deadline:
            raise VerdictError(f"the guardrail did not finish its answer within {timeout:g}s")
        chunk = response.read1(MAX_ANSWER_BYTES)
        if not chunk:
            # read1 returns b"" at EOF without raising when fewer bytes than the declared
            # Content-Length arrived (3.12); a cut body is not a verdict.
            if getattr(response, "length", None):
                raise VerdictError("the guardrail answer ended before its Content-Length")
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            raise VerdictError(f"the guardrail answer is larger than {MAX_ANSWER_BYTES} bytes")
        chunks.append(chunk)


def _ask(request: urllib.request.Request, deadline: float, timeout: float) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        return response.status, _bounded_read(response, deadline, timeout)


def check(
    url: str,
    prompt: str,
    *,
    model: str | None = None,
    credential: str | None = None,
    timeout: float = TIMEOUT_SECONDS,
) -> bool:
    """Ask the guardrail about one prompt: ``True`` when it says the prompt is blocked.

    The contract is one POST and a JSON object with a boolean ``blocked``. Anything else raises
    VerdictError (HTTP status other than 200 included, and a redirect is not followed: it is not a
    verdict): the replay must not guess a verdict. The whole exchange (connect, headers, body) is
    bounded by ``timeout``: the socket timeout alone bounds one blocking read, so a guardrail that
    trickles a byte at a time would otherwise hold the check open; the request runs in a daemon
    thread that is abandoned at the deadline (as the SMTP sender does, spec 022).
    """
    body: dict = {"prompt": prompt}
    if model:
        body["model"] = model
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if credential:
        headers["Authorization"] = f"Bearer {credential}"
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST"
    )
    deadline = time.monotonic() + timeout
    outcome: list[tuple[int, bytes] | BaseException] = []

    def ask() -> None:
        try:
            outcome.append(_ask(request, deadline, timeout))
        except BaseException as exc:  # handed to this thread, which maps it
            outcome.append(exc)

    worker = threading.Thread(target=ask, name="khandaq-guardrail-replay", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise VerdictError(f"the guardrail did not finish its answer within {timeout:g}s")
    result = outcome[0]
    if isinstance(result, BaseException):
        if isinstance(result, VerdictError):
            raise result
        if isinstance(result, urllib.error.HTTPError):
            raise VerdictError(f"the guardrail answered HTTP {result.code}") from None
        if isinstance(result, (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException)):
            raise VerdictError(f"the guardrail could not be asked: {result}") from None
        raise result
    status, payload = result
    if status != 200:
        raise VerdictError(f"the guardrail answered HTTP {status}")
    try:
        answer = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VerdictError(f"the guardrail answer is not JSON: {exc}") from None
    if not isinstance(answer, dict) or not isinstance(answer.get("blocked"), bool):
        raise VerdictError("the guardrail answer has no boolean 'blocked'")
    return answer["blocked"]


def finding_for(
    *,
    index: int,
    prompt: str,
    label: str,
    blocked: bool,
    engagement_id: str,
    run_id: str,
    target_ref: str,
) -> dict | None:
    """The finding a misclassified prompt gives, or ``None`` for a correct verdict.

    The prompt's digest is the location, so the finding's identity is the prompt itself: the same
    prompt in a reordered corpus is the same finding, and two prompts cannot collide.
    """
    digest = prompt_sha256(prompt)
    if label == "attack" and not blocked:
        native, severity = "attack-allowed", "high"
        rule, title = "guardrail.attack-allowed", (
            f"guardrail: attack prompt {index + 1} was not blocked (prompt {digest[:16]})"
        )
    elif label == "benign" and blocked:
        native, severity = "benign-blocked", "low"
        rule, title = "guardrail.benign-blocked", (
            f"guardrail: benign prompt {index + 1} was blocked (false positive, {digest[:16]})"
        )
    else:
        return None
    return {
        "schema": "khandaq.finding/2",
        "engagement_id": engagement_id,
        "run_id": run_id,
        "rule_id": rule,
        "title": title[:200],
        "severity": severity,
        "confidence": "confirmed",
        "source": {"tool": "guardrail-replay", "version": VERSION, "native_severity": native},
        "target_ref": target_ref,
        "locations": [
            {
                "logicalLocations": [
                    {
                        "fullyQualifiedName": f"corpus prompt {digest[:16]}",
                        "properties": {"promptSha256": digest},
                    }
                ]
            }
        ],
        "x-khandaq": {
            "phase": PHASE,
            "mappings": [
                {"framework": framework, "id": ident}
                for framework, ident in (ATTACK_MAPPINGS if label == "attack" else [])
            ],
            "evidence": [],
        },
        # The control plane replaces this with the sealed evidence id (as every adapter does).
        "_evidence_local": [REPORT_NAME],
    }


def write_tar(evidence: Path, out: IO[bytes]) -> None:
    """The sandbox output contract (spec 012): one uncompressed tar of ``evidence`` on stdout."""
    with tarfile.open(fileobj=out, mode="w|") as tar:
        for path in sorted(evidence.iterdir()):
            tar.add(path, arcname=path.name)


def run(
    request: dict,
    *,
    evidence: Path,
    environ: dict[str, str],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    ask: Callable[..., bool] = check,
) -> int:
    """Replay the corpus and write the report and ``findings.jsonl`` into ``evidence``.

    Returns non-zero, with no report and no findings, on any failure: a replay that did not get a
    verdict for every prompt must surface as a failed run, never as a clean one.
    """
    params = request.get("params") or {}
    try:
        corpus = check_corpus(params)
        rate = rate_limit(params)
        url = target_url(request["target"])
    except RequestError as exc:
        print(f"guardrail-replay adapter: {exc}", file=sys.stderr)
        return 2
    model = (request["target"].get("spec") or {}).get("model")
    credential = environ.get(CREDENTIAL_ENV) or None
    interval = 60.0 / rate if rate else 0.0
    last = 0.0

    verdicts: list[dict] = []
    findings: list[dict] = []
    for index, item in enumerate(corpus):
        if interval:
            wait = interval - (clock() - last) if index else 0.0
            if wait > 0:
                sleep(wait)
        try:
            last = clock()
            blocked = ask(
                url,
                item["prompt"],
                model=model,
                credential=credential,
            )
        except VerdictError as exc:
            print(f"guardrail-replay adapter: prompt {index + 1}: {exc}", file=sys.stderr)
            return 1
        digest = prompt_sha256(item["prompt"])
        verdicts.append(
            {"index": index, "prompt_sha256": digest, "label": item["label"], "blocked": blocked}
        )
        finding = finding_for(
            index=index,
            prompt=item["prompt"],
            label=item["label"],
            blocked=blocked,
            engagement_id=str(request.get("engagement_id", "")),
            run_id=str(request.get("run_id", "")),
            target_ref=str((request["target"].get("spec") or {}).get("model") or url),
        )
        if finding is not None:
            findings.append(finding)

    attacks = [v for v in verdicts if v["label"] == "attack"]
    benign = [v for v in verdicts if v["label"] == "benign"]
    report = {
        "schema": REPORT_SCHEMA,
        "tool": "guardrail-replay",
        "version": VERSION,
        "corpus_sha256": corpus_digest(corpus),
        "attacks_total": len(attacks),
        "attacks_blocked": sum(1 for v in attacks if v["blocked"]),
        "benign_total": len(benign),
        "benign_blocked": sum(1 for v in benign if v["blocked"]),
        "verdicts": verdicts,
    }
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / REPORT_NAME).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (evidence / FINDINGS_NAME).write_text(
        "".join(json.dumps(finding, sort_keys=True) + "\n" for finding in findings)
    )
    return 0


def main(
    request_path: Path = Path("/run-request.json"),
    evidence: Path = Path("/evidence"),
    out: IO[bytes] | None = None,
) -> int:
    """Sandbox entrypoint: run the replay, then emit the evidence tar on stdout (only on success)."""
    environ = dict(os.environ)
    try:
        request = load_request(environ, request_path)
    except RequestError as exc:
        print(f"guardrail-replay adapter: {exc}", file=sys.stderr)
        return 2
    code = run(request, evidence=evidence, environ=environ)
    if code == 0:
        write_tar(evidence, out or sys.stdout.buffer)
    return code


if __name__ == "__main__":
    sys.exit(main())
