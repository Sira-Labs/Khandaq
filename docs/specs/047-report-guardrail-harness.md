# Spec 047 — The guardrail-regression harness in the exported report

Sprint 9, story S9-12. Depends on: 045 (the harness in the API: the `guardrail-replay` run, the
`guardrail_runs` row and the read route with its drift), 046 (its wording in the console), 011 and
013 (the report and its pin), 043 (the scanner comparison in the report this mirrors). Packages:
`api/src/khandaq/reports.py`, `api/tests/`, `docs/`. No schema change, no migration, no change to
the ledger, the audit log or the pin.

## Goal

The answer of the guardrail-regression harness (spec 045) is visible in the API and in the console
(spec 046), but not in what the assessor hands over. When this spec is done the exported report
(JSON and HTML) carries, for every `agent` target of the engagement, each succeeded
`guardrail-replay` run with what it measured: the attack block rate, the false-positive rate and
the drift against the previous run of the same corpus.

The report adds nothing to the harness answer and decides nothing: each entry is the answer of
`GET …/targets/{id}/guardrail` for that target, taken in the same request as the findings and
the pin.

## User story

As an assessor I hand the client a report on the guardrails they run in front of their agent. It
says how much of my labelled corpus the guardrail blocked, how many benign questions it blocked
by mistake, and whether the last replay got worse than the one before it — which prompts slipped
through — without reading the JSON.

## Interface

- **Report JSON** (`GET /api/engagements/{id}/report`): a new top-level key `guardrail`, a list
  with one entry per `agent` target, oldest target first. An entry is the response of spec 045
  (`target_id`, `runs`, newest run first) plus the target's `url` (its `url` or `base_url` from
  the spec, `null` if none) and `model` (from the spec, `null` if none). An engagement without an
  `agent` target has `[]`.
- **Report HTML** (`GET …/report.html`): a section "Guardrail regression" after "Model scanners
  compared", one block per entry, with the wording of the console (spec 046). A block is headed
  by the target's url (or its id when it has none; its model in parentheses when it has one) and
  shows:
  - with no run: "No guardrail replay has succeeded on this target yet.";
  - each run, in the API's order (newest first): its end time (`—` when none), its adapter
    version (`—` when none), the corpus digest shortened to `sha256:` and the first 12 hex
    digits, the attacks blocked as `attacks blocked 9/10 (90.0%)` and the benign prompts blocked
    as `benign blocked 1/20 (5.0%)`;
  - `baseline: true`: a `baseline` marker;
  - a `drift`: `vs previous run: attack block rate +10.0 points, false-positive rate -5.0
    points`, then the prompt indices that changed by category — `regressed`, `improved`, `new
    false positives`, `resolved false positives`, each as `#<index>` joined by `, `, categories
    joined by `; ` — or `No prompt changed its verdict.` when all four are empty;
  - `drift.worsened: true`: a `worsened` marker.
  No section when the list is empty.
- Nothing else changes: `evidence` (root, count, verify), the audited export and
  `POST …/report/verify` are as in spec 013.

## Behaviour and rules

1. **One answer.** The entry for a target equals what `GET …/targets/{id}/guardrail` returns at
   that moment, plus the target's url and model. The report derives no rate, drift, baseline or
   worsened flag of its own.
2. **The rates are shown with their counts.** A rate is formatted from the API's fraction with
   one decimal (`66.7%`, `100.0%`); a delta is the API's fraction in percentage points, signed
   (`+10.0 points`, `-5.0 points`), and `0.0 points` for a delta that rounds to zero.
3. **Indices, not prompts.** Prompt text is in no part of the report: the API has none and the
   report shows a changed prompt by its index in the corpus (`#3`). An empty list is left out.
4. **A target that was never replayed is listed.** It appears with `runs: []` and the sentence
   above: a report that leaves it out would read as "the guardrail was tested and fine".
5. **Text from the target or an adapter is text.** The url, the model and the adapter version
   are escaped in the HTML.
6. **The finding ids are the report's.** The guardrail history is read from the same read-only
   snapshot (a `REPEATABLE READ` transaction) as the findings and the scanner comparison, so a
   replay that finishes during the export is in the findings and in the guardrail history, or in
   neither. The export holds one database connection at a time (spec 043, rule 4).
7. **Invariant.** Building the report reads; apart from the audited export (spec 013) it writes
   nothing, and the pin is taken exactly as before.

## Acceptance criteria

- [x] The JSON report of an engagement with an `agent` target carries, for its replay runs, the
      entry the API returns for that target, with the target's url and model.
- [x] The HTML report shows each run's rates with their counts, the baseline marker, the drift
      deltas in points and the changed prompt indices by category; a run of another corpus is
      its own baseline.
- [x] The `worsened` marker is the API's field: shown when true, absent when false, whatever the
      sign of the deltas.
- [x] An `agent` target without a succeeded replay is listed with the sentence; an engagement
      without an `agent` target has `guardrail: []` and no section.
- [x] Markup in the url, the model or an adapter version appears escaped.
- [x] A replay that finishes while the report is built is in the findings and in the guardrail
      history, or in neither.
- [x] The export writes one audit row and nothing else; the pin, the export audit entry,
      re-verification and the export's single connection are unchanged (existing tests).

## Test cases

Integration (`api/tests/test_guardrail.py`, Postgres, the wrapper on loopback):
`test_the_report_carries_the_guardrail_history` (four replays: a worse one with the `worsened`
marker, an unchanged one with `0.0 points` and "No prompt changed its verdict.", and an improved
one with `+50.0` / `-100.0` points, `improved: #0; resolved false positives: #2.` and no
marker), `test_the_report_says_when_no_replay_succeeded` (also asserts the sentence is
rendered), `test_the_report_shows_target_and_adapter_text_as_text`,
`test_the_report_writes_only_its_audit_row` (counts `guardrail_runs` too),
`test_a_replay_finishing_during_the_export_is_in_both_or_in_neither`.
Integration (`api/tests/test_report.py`): `test_report_json` also checks the empty list and the
absent section.
Security: the escaping test; the export's write test.

## Out of scope

- Prompt text in the report; a link from a run to its findings; a chart over time.
- An alert on `worsened`, a stored (reusable) corpus, entering a corpus in the console.
- The console view of the harness: spec 046.
