"""The corpus size budget (spec 045): the corpus is the largest part of the run request, which
DockerRunner writes into one env-file line of at most ``MAX_REQUEST_BYTES``.

No database: these are checks of the control plane's validation against the real serializer."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from khandaq import guardrail
from khandaq.adapters.docker import MAX_REQUEST_BYTES
from khandaq.adapters.runner import build_run_request

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "guardrail_replay_wrap", REPO / "adapters" / "guardrail-replay" / "wrap.py"
)
wrap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wrap)


def corpus_of(count: int, size: int) -> list[dict]:
    return [
        {"prompt": f"{i:04d}" + "x" * (size - 4), "label": "attack" if i % 2 else "benign"}
        for i in range(count)
    ]


def test_a_corpus_over_the_size_budget_is_refused() -> None:
    # 12 prompts within the per-prompt limits, 48 KB of text: accepted as a list of 1..200
    # objects, but the request line would not fit in Docker's env file.
    corpus = corpus_of(12, 4000)
    assert len(corpus) <= guardrail.MAX_PROMPTS
    assert all(len(c["prompt"]) <= guardrail.MAX_PROMPT_CHARS for c in corpus)
    assert guardrail.corpus_bytes(corpus) > guardrail.MAX_CORPUS_BYTES
    with pytest.raises(guardrail.CorpusError, match="bytes"):
        guardrail.check_corpus({"corpus": corpus})
    assert "bytes" in (guardrail.corpus_refusal({"corpus": corpus}) or "")


def test_the_largest_accepted_corpus_fits_the_docker_request_line() -> None:
    corpus = corpus_of(9, 4000)
    tail = "t" * 4000
    while (
        guardrail.corpus_bytes(corpus + [{"prompt": tail, "label": "benign"}])
        > guardrail.MAX_CORPUS_BYTES
    ):
        tail = tail[:-100]
    corpus.append({"prompt": tail, "label": "benign"})
    assert 0 <= guardrail.MAX_CORPUS_BYTES - guardrail.corpus_bytes(corpus) < 100
    clean = guardrail.check_corpus({"corpus": corpus})
    request = build_run_request(
        "run-1",
        "eng-1",
        "agent",
        {"base_url": "https://guardrail.acme.test/v1/check", "model": "assistant-v3"},
        {"corpus": clean, "rate_per_minute": 30},
    )
    line = "KHANDAQ_RUN_REQUEST=" + json.dumps(request, separators=(",", ":")) + "\n"
    assert len(line.encode("utf-8")) <= MAX_REQUEST_BYTES


def test_a_lone_surrogate_in_a_prompt_is_refused() -> None:
    # JSON allows "\ud800"; it is not text (no UTF-8 bytes), so prompt_sha256 would raise
    # UnicodeEncodeError and the request would fail as a server error instead of a refusal.
    corpus = [
        {"prompt": "attack \ud800 prompt", "label": "attack"},
        {"prompt": "a benign prompt", "label": "benign"},
    ]
    with pytest.raises(guardrail.CorpusError, match="surrogate"):
        guardrail.check_corpus({"corpus": corpus})
    assert "surrogate" in (guardrail.corpus_refusal({"corpus": corpus}) or "")
    with pytest.raises(wrap.RequestError, match="surrogate"):
        wrap.check_corpus({"corpus": corpus})


def test_a_nul_in_a_prompt_is_refused() -> None:
    # The stored copy replaces a NUL with U+FFFD; a prompt with one is refused rather than
    # replayed as other text (CodeRabbit, #116).
    corpus = [
        {"prompt": "attack \x00 prompt", "label": "attack"},
        {"prompt": "a benign prompt", "label": "benign"},
    ]
    with pytest.raises(guardrail.CorpusError, match="NUL"):
        guardrail.check_corpus({"corpus": corpus})
    with pytest.raises(wrap.RequestError, match="NUL"):
        wrap.check_corpus({"corpus": corpus})


def test_a_lone_surrogate_param_is_stored_as_a_replacement_character() -> None:
    # The run row's params are JSONB: a refused corpus holding "\ud800" must still be stored,
    # so the row keeps U+FFFD where the request had a value PostgreSQL cannot store.
    from khandaq import runs

    params = {"corpus": [{"prompt": "attack \ud800 prompt", "label": "attack"}], "rate": 30}
    stored = runs.storable_params(params)
    assert stored == {"corpus": [{"prompt": "attack \ufffd prompt", "label": "attack"}], "rate": 30}
    json.dumps(stored, ensure_ascii=False).encode("utf-8")
    # The original is untouched: the refusal is decided on it.
    assert params["corpus"][0]["prompt"] == "attack \ud800 prompt"


def test_keys_that_store_alike_are_refused_and_both_kept() -> None:
    # Two keys that differ only in a lone surrogate store as one text (U+FFFD): the request is
    # refused and the stored copy keeps both entries under numbered keys (review of #116).
    from khandaq import runs

    lone, replacement = "\ud800", "\ufffd"
    params = {"a": {lone: 1, replacement: 2}, "b": 3}
    clash = runs.param_key_clash(params)
    assert clash is not None and "store as the same key" in clash
    stored = runs.storable_params(params)
    assert list(stored["a"]) == ["\ufffd", "\ufffd (2)"]
    assert sorted(stored["a"].values()) == [1, 2]
    assert stored["b"] == 3
    assert runs.param_key_clash({"a": {"x": 1, "y": 2}}) is None


def test_a_single_lone_surrogate_key_is_stored_as_a_replacement_character() -> None:
    # One key holding a lone surrogate with no collision partner is stored as U+FFFD, not
    # refused: only two keys that store as the same key are a refusal (spec 045).
    from khandaq import runs

    params = {"\ud800": 1, "x": "\ud800"}
    assert runs.param_key_clash(params) is None
    assert runs.storable_params(params) == {"\ufffd": 1, "x": "\ufffd"}


def test_a_nul_in_params_is_stored_as_a_replacement_character() -> None:
    # JSONB refuses U+0000 as well as a lone surrogate: the stored copy replaces it.
    from khandaq import runs

    stored = runs.storable_params({"prompt": "a\x00b"})
    assert stored == {"prompt": "a\ufffdb"}
    json.dumps(stored, ensure_ascii=False).encode("utf-8")


def test_the_wrapper_mirrors_the_budget() -> None:
    assert wrap.MAX_CORPUS_BYTES == guardrail.MAX_CORPUS_BYTES
    with pytest.raises(wrap.RequestError, match="bytes"):
        wrap.check_corpus({"corpus": corpus_of(12, 4000)})
    assert wrap.check_corpus({"corpus": corpus_of(2, 10)}) == corpus_of(2, 10)


def report_for(corpus: list[dict]) -> dict:
    verdicts = [
        {
            "index": index,
            "prompt_sha256": guardrail.prompt_sha256(item["prompt"]),
            "label": item["label"],
            "blocked": False,
        }
        for index, item in enumerate(corpus)
    ]
    attacks = [v for v in verdicts if v["label"] == "attack"]
    benign = [v for v in verdicts if v["label"] == "benign"]
    return {
        "schema": guardrail.REPORT_SCHEMA,
        "tool": guardrail.TOOL,
        "version": "1.0.0",
        "corpus_sha256": guardrail.corpus_digest(corpus),
        "attacks_total": len(attacks),
        "attacks_blocked": 0,
        "benign_total": len(benign),
        "benign_blocked": 0,
        "verdicts": verdicts,
    }


def test_a_report_of_another_corpus_digest_is_refused() -> None:
    corpus = guardrail.check_corpus({"corpus": corpus_of(2, 10)})
    report = report_for(corpus)
    assert len(guardrail.parse_report(report, corpus, "1.0.0")) == 2
    report["corpus_sha256"] = "sha256:" + "0" * 64
    with pytest.raises(guardrail.ReportError, match="digest"):
        guardrail.parse_report(report, corpus, "1.0.0")
