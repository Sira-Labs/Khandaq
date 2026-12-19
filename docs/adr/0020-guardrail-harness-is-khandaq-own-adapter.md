# ADR-0020: The guardrail-regression harness is Khandaq's own replay adapter over an `agent` target

- **Status:** Accepted (implementer, under ADR-0018; the owner can reverse it with a new ADR)
- **Date:** 2026-12-18
- **Deciders:** implementer, for the owner. Details the guardrail harness of sprint 9 (spec 045).

## Context

Sprint 9 ends with the guardrail-regression harness (phase 09). The gap it closes is stated in
`docs/research/03-gaps-and-what-to-build.md`: nothing replays an attack corpus against a
guardrail configuration and tracks **block rate** and **false-positive drift**. Two designs were
possible. One wraps a guardrail framework (NeMo Guardrails, Guardrails AI, LlamaFirewall): all of
them need a model to run, so they cannot be exercised deterministically in CI or in the nightly
sandbox, and they would test the framework's own rails rather than the configuration the client
actually runs. The other replays a corpus against the guardrail endpoint the client runs.

## Decision

1. **Khandaq's own adapter, not a wrapped tool.** `guardrail-replay` (version 1.0.0) is a small
   Python wrapper of our own in `adapters/guardrail-replay/`, built and run like the other adapter
   images (pinned, hardened, no network but the in-scope target). ADR-0001 says Khandaq
   orchestrates attack tools instead of reimplementing them; this is not an attack tool but the
   measurement itself, which no third-party tool performs. **It ships no prompts, probes or
   attack library:** the labelled corpus is the assessor's, passed in the run's params.
2. **The guardrail is an `agent` target.** Its `base_url` is the guardrail's check endpoint, an
   HTTP service the engagement's scope allows like any agent endpoint, reached through the
   spec-012 egress forwarder and nothing else. No new target type, no change to the scope lock.
3. **An explicit verdict contract, fail closed.** One `POST` per prompt with
   `{"prompt": …}` (and `"model"` when the target names one) must answer HTTP 200 and a JSON
   object with a boolean `blocked`. A different status, no JSON, or a `blocked` that is not a
   boolean **fails the run**: a verdict that could not be read is not a pass. An optional
   `rate_per_minute` in the params paces the requests, so the adapter can declare
   `paces_requests`.
4. **Misclassifications are findings; the measurement is a table.** An attack prompt that was
   not blocked is `guardrail.attack-allowed` (`high`, OWASP LLM 2025/2026 LLM01 and ATLAS
   AML.T0051); a benign prompt that was blocked is `guardrail.benign-blocked` (`low`, unmapped;
   a false positive has no framework category). Each carries the prompt's SHA-256 in its
   location, so a prompt is its own identity across runs and corpus orders. The per-prompt
   verdicts go into `guardrail_runs`, validated against the corpus the control plane stored;
   block rate and false-positive rate are computed on read, and drift compares a run with the
   previous run of the **same** corpus.
5. **The prompt text stays in the run's params.** Findings, the sealed report and log lines carry
   the prompt's digest only: an evidence file read by the report or downloaded by a role does not
   repeat the assessor's corpus.

## Alternatives considered

| Option | Pros | Cons | Why not |
|---|---|---|---|
| Wrap NeMo Guardrails / LlamaFirewall | A real guardrail framework in the loop | Needs a model and a GPU; not reproducible in CI; tests the framework, not the client's configuration | Does not fit the sandbox or the gap |
| Reuse the promptfoo adapter | Already a registered adapter | Its sandbox wrapper is still blocked (spec 029/030); and it is an eval tool, not the client's guardrail | Not runnable |
| Judge "blocked" from a chat answer's text | Works against any chat endpoint | Fuzzy refusal detection: the measurement would rest on a heuristic | A check endpoint answers a boolean |
| A new `guardrail` target type | Domain naming | Changes the scope lock, a schema constraint, the validators and the console; the agent endpoint is the same shape | Unnecessary authorised-use surface |
| **Own replay adapter on an agent target (chosen)** | Deterministic, no new scope surface, corpus is the assessor's | One more adapter image to build (Owner: release workflow) | Accepted |

## Consequences

- The image `khandaq-adapter-guardrail-replay:1.0.0` must be added to the `release.yml` matrix,
  which a nightly run does not edit: an `Owner:` line in `TASKS.md`.
  (Resolved 2026-12-19: the matrix entry was added by a nightly run. ADR-0018 keeps a run from
  workflow permissions, not from the list of images the release builds.)
- The console, the exported report and an alert on `worsened` are not in spec 045; they follow
  as their own stories.
- A corpus lives in the run's params, so a campaign can re-run the same corpus; storing a corpus
  as a target's content is a later story if needed.
