# Spec 046 — The guardrail-regression harness in the console

Sprint 9, story S9-11. Depends on: 045 (the harness in the API: the `guardrail-replay` run, the
`guardrail_runs` row and the read route with its drift), 042 (the read-only comparison panel this
mirrors), 015 (the runs panel). Packages: `web/src/`, `docs/`, plus the spec 045 review
follow-ups the pull request carries in `api/` and `adapters/` (no new route, field or schema):
a corpus prompt holding a lone surrogate and a params key collision after sanitising are
refused in `run_refusal`, and a run's (and a campaign's) stored params are a sanitised copy
(`runs.storable_params`; a lone surrogate or a NUL elsewhere in `params` is stored as U+FFFD,
not refused). Those follow-ups touch the run-refusal path and the stored run
record, so the pull request waits for the owner's sign-off instead of auto-merge
(CLAUDE.md, ADR-0018); the console work itself changes no API.

## Goal

The answer of the guardrail harness (spec 045) is an API answer. When this spec is done the
console shows it: for every `agent` target of an engagement, each succeeded `guardrail-replay`
run and what it measured — the attack block rate, the false-positive rate, and the drift against
the previous run of the same corpus.

The console adds nothing to the answer and decides nothing: it shows what
`GET …/targets/{id}/guardrail` returns.

## User story

As an assessor I re-run my labelled corpus against the client's guardrail every week. On the
engagement page I see whether the guardrail got worse: which prompts are let through now that
were blocked before, whether benign questions are blocked now, and by how much the two rates
moved — without reading the JSON.

## Interface

- **`api.guardrail(engagementId, targetId)`** returns `GuardrailHistory` (the response of
  spec 045: `target_id`, `runs`, newest first). Each run: `run_id`, `adapter_version`,
  `ended_at`, `corpus_sha256`, `attacks_total`, `attacks_blocked`, `attack_block_rate`,
  `benign_total`, `benign_blocked`, `false_positive_rate`, `baseline`, `drift` (`null` for a
  baseline). `drift`: `previous_run_id`, `attack_block_rate_delta`,
  `false_positive_rate_delta`, `regressed`, `improved`, `new_false_positives`,
  `resolved_false_positives`, `worsened`.
- **Panel** `GuardrailPanel` on the engagement page, next to the scanner comparison: one block
  per `agent` target (labelled as in the launcher, spec 038). The panel is not shown for an
  engagement without an `agent` target. Each block shows:
  - with no run: "No guardrail replay has succeeded on this target yet.";
  - each run, in the API's order (newest first): its end time and adapter version, the corpus
    digest shortened to `sha256:` and the first 12 hex digits, the attacks blocked as
    `attacks blocked 9/10 (90.0%)` and the benign prompts blocked as
    `benign blocked 1/20 (5.0%)`;
  - `baseline: true`: a `baseline` badge;
  - a `drift`: a line `vs previous run: attack block rate +10.0 points, false-positive rate
    -5.0 points`, the prompt indices that changed by category — `regressed`, `improved`,
    `new false positives`, `resolved false positives`, each as `#<index>` joined by `, ` — or
    "No prompt changed its verdict." when all four are empty;
  - `drift.worsened: true`: a `worsened` badge.

## Behaviour

1. **What is shown is the API's answer.** `baseline` and `worsened` are the API's fields; the
   console does not derive them from the deltas or the counts. A run the API marks `worsened`
   without a changed prompt is shown as worsened; one with a negative delta and `worsened:
   false` carries no badge. A drift the API does not send is not shown.
2. **The rates are shown with their counts.** A rate is formatted from the API's fraction with
   one decimal (`(rate * 100).toFixed(1)` and `%`); a delta is the API's fraction in percentage
   points, signed (`+`), with one decimal, and `0.0 points` for a delta that rounds to zero.
3. **Indices, not prompts.** The API has no prompt text; a changed prompt is its index in the
   corpus (`#3`). An empty list is left out.
4. **Empty is said, not left blank.** An agent target without a succeeded guardrail replay says
   so; it is not hidden.
5. **It follows the runs.** The panel reads the engagement's runs (the same query as the runs
   panel: one request, one poll) and reads a target's history only after that answer has
   arrived. While that answer is pending each block shows `Loading…`; when the runs request
   fails the panel shows its error (`role="alert"`) and no history is read — the blocks are not
   left silently empty — and the history is read as usual once the runs answer arrives. The
   history query is keyed on the final `guardrail-replay` runs of the engagement: a replay
   that finishes makes a new key, so the history is read again after it — also while an earlier
   read is still in flight, where a plain invalidation hands back that same read. The ledger,
   the findings and the comparison are refreshed by the runs panel as before; the guardrail
   history needs no invalidation.
6. **Errors are shown per target.** A failed request (404, 409 for a target that is no longer an
   `agent` target, a 5xx) shows the API's message for that target; the other targets' blocks are
   unaffected. A failed runs request is not a target's error: it is shown once for the panel.
7. **Invariant.** The panel only reads. It starts no run, enters no corpus and changes no
   finding.

## Acceptance criteria

- [x] The panel shows, for an agent target with two runs of one corpus, the rates with their
      counts, the baseline badge, the drift deltas in points and the changed prompt indices by
      category; a third run of another corpus is its own baseline.
- [x] The `worsened` badge is the API's field: shown when it is true and absent when it is false,
      whatever the sign of the deltas.
- [x] An agent target without a run says so; an engagement without an `agent` target shows no
      panel and sends no request.
- [x] When a run finishes, the guardrail view is requested again.
- [x] A failed request shows the API's message for that target and not for the other target.
- [x] An adapter version carrying markup is shown as text; the panel has no control that writes.
- [x] Unchanged: `make lint` and `pnpm test`.

## Test cases

Unit (`web/src/__tests__/guardrail.test.tsx`): `shows each run's rates, the baseline and the
drift with its changed prompts`, `shows the API's worsened flag and not a verdict of its own`,
`says so for an agent target without a run and hides the panel without one`,
`shows markup from the API as text and has no control`, `shows the API's error for one target
and the other target's runs`, `shows that the runs list is loading or failed, and reads the
history once it arrives`, `keys the history on the final replay runs only`, `reads the
history after the runs list, and again when a replay is final`. Unit
(`web/src/__tests__/runs.test.tsx`): the finished-run refresh invalidates the ledger, the
findings and the comparison and leaves the guardrail history to its key. Unit
(`web/src/__tests__/api.test.ts`): the guardrail route.
Security: the markup test; the panel has no control that writes.

## Out of scope

- The harness in the exported report: the next story of sprint 9.
- Entering or storing a corpus in the console (a corpus is a run parameter, spec 045).
- An alert on `worsened`; links from a run to its findings; a chart over time.
