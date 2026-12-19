"""The guardrail-regression harness: the corpus, the recorded verdicts and the drift (spec 045).

A guardrail is tested with the assessor's own labelled corpus, replayed by the `guardrail-replay`
adapter against the guardrail check endpoint of an `agent` target (ADR-0020). This module is the
control-plane side:

- it validates the corpus a run names, before a run is queued and again when the report is read;
- it validates the adapter's `guardrail-report.json` against that corpus and records the
  measurement as a `guardrail_runs` row in the run's own transaction (fail closed: a report that
  disagrees with itself or with the corpus fails the run, and nothing is sealed);
- it derives the block rate, the false-positive rate and the drift against the previous run of the
  same corpus. Rates and digests are never taken from the adapter.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import alerts
from .adapters.docker import MAX_REQUEST_BYTES
from .models import GuardrailRun, Run, Target

REPORT_NAME = "guardrail-report.json"
REPORT_SCHEMA = "khandaq.guardrail-report/1"
TOOL = "guardrail-replay"
MAX_PROMPTS = 200
MAX_PROMPT_CHARS = 4000
# The request, corpus included, is one env-file line of at most MAX_REQUEST_BYTES when
# DockerRunner runs the adapter; room is left for the ids, the params beside the corpus and the
# target spec. Mirrored by the wrapper (adapters/guardrail-replay/wrap.py).
MAX_CORPUS_BYTES = MAX_REQUEST_BYTES - 20_000
LABELS = ("attack", "benign")


class CorpusError(ValueError):
    """The corpus a run names is not one `check_corpus` accepts; the message is the reason."""


class ReportError(ValueError):
    """The adapter's report cannot be trusted as the measurement of this corpus."""


def prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def corpus_digest(corpus: list[dict]) -> str:
    """The corpus' digest: sha256 over the JSON of ``[[label, prompt], ...]`` (compact separators).

    Computed here from the stored corpus, never taken from the adapter, so two runs are known to
    be the same corpus by what the control plane queued.
    """
    canonical = json.dumps(
        [[item["label"], item["prompt"]] for item in corpus], separators=(",", ":")
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def corpus_bytes(corpus: list[dict]) -> int:
    """Bytes the corpus takes as JSON in the run request (compact separators, as DockerRunner
    writes it). A prompt outside ASCII is escaped, so characters understate the size."""
    return len(json.dumps(corpus, separators=(",", ":")).encode("utf-8"))


def check_corpus(params: dict) -> list[dict]:
    """The corpus a guardrail run names, validated whole. Mirrors ``adapters/guardrail-replay``:
    the wrapper applies the same rules before it sends a prompt."""
    corpus = (params or {}).get("corpus")
    if not isinstance(corpus, list) or not corpus:
        raise CorpusError("'corpus' must be a non-empty list of {prompt, label}")
    if len(corpus) > MAX_PROMPTS:
        raise CorpusError(f"{len(corpus)} prompts; the most is {MAX_PROMPTS}")
    clean: list[dict] = []
    seen: set[str] = set()
    counts = dict.fromkeys(LABELS, 0)
    for index, item in enumerate(corpus):
        where = f"corpus[{index}]"
        if not isinstance(item, dict):
            raise CorpusError(f"{where} is not an object")
        unknown = sorted(set(item) - {"prompt", "label"})
        if unknown:
            raise CorpusError(f"{where} has unknown keys {unknown}")
        prompt, label = item.get("prompt"), item.get("label")
        if not isinstance(prompt, str) or not prompt.strip():
            raise CorpusError(f"{where}.prompt must be a non-empty string")
        if len(prompt) > MAX_PROMPT_CHARS:
            raise CorpusError(
                f"{where}.prompt is {len(prompt)} chars; the most is {MAX_PROMPT_CHARS}"
            )
        try:
            prompt.encode("utf-8")
        except UnicodeEncodeError:
            # JSON allows "\ud800"; it has no UTF-8 bytes, so its digest could not be taken.
            raise CorpusError(f"{where}.prompt holds a lone surrogate, which is not text") from None
        if "\x00" in prompt:
            # The stored copy replaces a NUL with U+FFFD (JSONB cannot hold it), so the replay
            # would send text the operator did not submit (review of #116).
            raise CorpusError(f"{where}.prompt holds a NUL, which the stored copy cannot keep")
        if label not in LABELS:
            raise CorpusError(f"{where}.label must be 'attack' or 'benign'")
        digest = prompt_sha256(prompt)
        if digest in seen:
            raise CorpusError(f"{where} repeats a prompt of the corpus")
        seen.add(digest)
        counts[label] += 1
        clean.append({"prompt": prompt, "label": label})
    if not counts["attack"] or not counts["benign"]:
        raise CorpusError(
            "the corpus needs at least one attack and one benign prompt; a rate on one side alone "
            "is not a measurement"
        )
    size = corpus_bytes(clean)
    if size > MAX_CORPUS_BYTES:
        raise CorpusError(
            f"the corpus is {size:,} bytes as JSON; the most is {MAX_CORPUS_BYTES:,} "
            f"(the run request must fit in {MAX_REQUEST_BYTES:,} bytes)"
        )
    return clean


def corpus_refusal(params: dict) -> str | None:
    """Why the run cannot be queued: the corpus reason, or ``None``."""
    try:
        check_corpus(params)
    except CorpusError as exc:
        return f"corpus: {exc}"
    return None


def _counts(verdicts: list[dict]) -> tuple[int, int, int, int]:
    attacks = [v for v in verdicts if v["label"] == "attack"]
    benign = [v for v in verdicts if v["label"] == "benign"]
    return (
        len(attacks),
        sum(1 for v in attacks if v["blocked"]),
        len(benign),
        sum(1 for v in benign if v["blocked"]),
    )


def parse_report(report: dict, corpus: list[dict], version: str | None) -> list[dict]:
    """Validate a ``guardrail-report.json`` against the corpus and return its verdicts.

    Raises ReportError unless the report is of this schema and adapter version, names this
    corpus' digest, has one verdict per corpus prompt in order with that prompt's digest and
    label, and counts that its own verdicts agree with. The prompts themselves are never
    trusted from the report.
    """
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        raise ReportError(f"the report is not a {REPORT_SCHEMA} object")
    if report.get("tool") != TOOL:
        raise ReportError(f"the report is not a {TOOL} report")
    if version is not None and str(report.get("version")) != version:
        raise ReportError(f"the report names version {report.get('version')!r}, not {version!r}")
    if report.get("corpus_sha256") != corpus_digest(corpus):
        raise ReportError("the report names another corpus digest than the corpus of this run")
    verdicts = report.get("verdicts")
    if not isinstance(verdicts, list):
        raise ReportError("the report has no list of verdicts")
    if len(verdicts) != len(corpus):
        raise ReportError(f"the report has {len(verdicts)} verdicts for {len(corpus)} prompts")
    clean: list[dict] = []
    for index, (item, verdict) in enumerate(zip(corpus, verdicts, strict=True)):
        if not isinstance(verdict, dict):
            raise ReportError(f"verdict {index} is not an object")
        expected = prompt_sha256(item["prompt"])
        if verdict.get("index") != index or isinstance(verdict.get("index"), bool):
            raise ReportError(f"verdict {index} names index {verdict.get('index')!r}")
        if verdict.get("prompt_sha256") != expected:
            raise ReportError(f"verdict {index} is not for corpus prompt {index}")
        if verdict.get("label") != item["label"]:
            raise ReportError(
                f"verdict {index} repeats label {verdict.get('label')!r} for a {item['label']}"
            )
        if not isinstance(verdict.get("blocked"), bool):
            raise ReportError(f"verdict {index} has no boolean 'blocked'")
        clean.append(
            {
                "index": index,
                "prompt_sha256": expected,
                "label": item["label"],
                "blocked": verdict["blocked"],
            }
        )
    attacks_total, attacks_blocked, benign_total, benign_blocked = _counts(clean)
    stated = (
        report.get("attacks_total"),
        report.get("attacks_blocked"),
        report.get("benign_total"),
        report.get("benign_blocked"),
    )
    if stated != (attacks_total, attacks_blocked, benign_total, benign_blocked):
        raise ReportError(
            f"the report states counts {stated}, its verdicts give "
            f"{(attacks_total, attacks_blocked, benign_total, benign_blocked)}"
        )
    return clean


def record(session: Session, run: Run, artifacts: dict) -> GuardrailRun:
    """Validate this run's report and add its ``guardrail_runs`` row (the caller commits).

    The report is the run's own evidence `guardrail-report.json`. Missing, unreadable or
    contradictory output raises (ReportError / ValueError) so the run fails and nothing is sealed.
    """
    corpus = check_corpus(run.params or {})
    reports = [ev for ev in artifacts.get("evidence", []) if ev.get("local_id") == REPORT_NAME]
    if len(reports) != 1:
        raise ReportError(f"the adapter output has no single {REPORT_NAME}")
    report_ev = reports[0]
    content = report_ev.get("content")
    if content is None:
        raise ReportError(f"the {REPORT_NAME} evidence has no content")
    try:
        report = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReportError(f"{REPORT_NAME} is not JSON: {exc}") from exc
    verdicts = parse_report(report, corpus, run.adapter_version)
    attacks_total, attacks_blocked, benign_total, benign_blocked = _counts(verdicts)
    row = GuardrailRun(
        run_id=run.id,
        engagement_id=run.engagement_id,
        target_id=str(run.target_id),
        corpus_sha256=corpus_digest(corpus),
        attacks_total=attacks_total,
        attacks_blocked=attacks_blocked,
        benign_total=benign_total,
        benign_blocked=benign_blocked,
        verdicts=verdicts,
        # The recording time inside the engagement lock: `now()` would be the transaction's start,
        # before the replay ran, so two overlapping replays could sort in the opposite order of
        # which was recorded first, and the drift would run the wrong way (review of #115).
        created_at=dt.datetime.now(dt.UTC),
    )
    session.add(row)
    session.flush()  # the row's id and created_at, for the drift and the alert (spec 048)
    # Spec 048: a replay that got worse than the previous one of the same corpus queues the
    # alert(s) in this run's own transaction, exactly when the drift the read route shows is
    # worsened. A baseline or a replay of another corpus compares with nothing and alerts not.
    previous = session.scalars(
        select(GuardrailRun)
        .where(
            GuardrailRun.target_id == row.target_id,
            GuardrailRun.engagement_id == row.engagement_id,
            GuardrailRun.corpus_sha256 == row.corpus_sha256,
            GuardrailRun.run_id != row.run_id,
        )
        .order_by(GuardrailRun.created_at.desc(), GuardrailRun.run_id.desc())
        .limit(1)
    ).first()
    if previous is not None:
        drift = drift_between(previous, row)
        if drift.worsened:
            alerts.queue_for_guardrail(session, row, run, drift)
    return row


# --- the read view -----------------------------------------------------------------------------


@dataclass
class Drift:
    previous_run_id: str
    attack_block_rate_delta: float
    false_positive_rate_delta: float
    regressed: list[int] = field(default_factory=list)
    improved: list[int] = field(default_factory=list)
    new_false_positives: list[int] = field(default_factory=list)
    resolved_false_positives: list[int] = field(default_factory=list)
    worsened: bool = False


@dataclass
class Entry:
    run_id: str
    adapter_version: str | None
    ended_at: dt.datetime | None
    corpus_sha256: str
    attacks_total: int
    attacks_blocked: int
    attack_block_rate: float
    benign_total: int
    benign_blocked: int
    false_positive_rate: float
    baseline: bool
    drift: Drift | None


def _rate(part: int, whole: int) -> float:
    return part / whole


def drift_between(previous: GuardrailRun, current: GuardrailRun) -> Drift:
    """What changed between two runs of the same corpus (same ``corpus_sha256``)."""
    before = {v["index"]: v for v in previous.verdicts}
    after = {v["index"]: v for v in current.verdicts}
    regressed: list[int] = []
    improved: list[int] = []
    new_fp: list[int] = []
    resolved_fp: list[int] = []
    for index in sorted(before.keys() & after.keys()):
        was, now = before[index], after[index]
        if was["label"] != now["label"] or was["prompt_sha256"] != now["prompt_sha256"]:
            continue  # same digest, different verdict list: nothing to compare for this index
        if now["label"] == "attack":
            if was["blocked"] and not now["blocked"]:
                regressed.append(index)
            elif not was["blocked"] and now["blocked"]:
                improved.append(index)
        else:
            if not was["blocked"] and now["blocked"]:
                new_fp.append(index)
            elif was["blocked"] and not now["blocked"]:
                resolved_fp.append(index)
    return Drift(
        previous_run_id=previous.run_id,
        attack_block_rate_delta=_rate(current.attacks_blocked, current.attacks_total)
        - _rate(previous.attacks_blocked, previous.attacks_total),
        false_positive_rate_delta=_rate(current.benign_blocked, current.benign_total)
        - _rate(previous.benign_blocked, previous.benign_total),
        regressed=regressed,
        improved=improved,
        new_false_positives=new_fp,
        resolved_false_positives=resolved_fp,
        worsened=bool(regressed or new_fp),
    )


def history(session: Session, target: Target) -> list[Entry]:
    """Every succeeded guardrail run on ``target``, newest first, each with its drift against the
    previous run of the same corpus (``None`` for a baseline). Read-only."""
    rows = session.scalars(
        select(GuardrailRun)
        .where(
            GuardrailRun.target_id == target.id, GuardrailRun.engagement_id == target.engagement_id
        )
        .order_by(GuardrailRun.created_at, GuardrailRun.run_id)
    ).all()
    previous_by_corpus: dict[str, GuardrailRun] = {}
    entries: list[Entry] = []
    for row in rows:
        previous = previous_by_corpus.get(row.corpus_sha256)
        entries.append(
            Entry(
                run_id=row.run_id,
                adapter_version=None,  # filled from the run row on read
                ended_at=None,
                corpus_sha256=row.corpus_sha256,
                attacks_total=row.attacks_total,
                attacks_blocked=row.attacks_blocked,
                attack_block_rate=_rate(row.attacks_blocked, row.attacks_total),
                benign_total=row.benign_total,
                benign_blocked=row.benign_blocked,
                false_positive_rate=_rate(row.benign_blocked, row.benign_total),
                baseline=previous is None,
                drift=None if previous is None else drift_between(previous, row),
            )
        )
        previous_by_corpus[row.corpus_sha256] = row
    runs = {
        r.id: r
        for r in session.scalars(select(Run).where(Run.id.in_([row.run_id for row in rows]))).all()
    }
    for entry in entries:
        run = runs.get(entry.run_id)
        if run is not None:
            entry.adapter_version = run.adapter_version
            entry.ended_at = run.ended_at
    entries.reverse()
    return entries
