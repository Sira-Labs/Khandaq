# Spec 043 — The scanner comparison in the exported report

Sprint 9, story S9-8. Depends on: 041 (the comparison), 042 (its wording in the console), 011 and
013 (the report and its pin). Packages: `api/src/khandaq/reports.py`, `api/tests/`, `web/src/` (one sentence of
the panel), `docs/`. No schema change, no migration, no change to the ledger, the audit log or the pin.

## Goal

The comparison of the two model scanners (spec 041) is visible in the API and in the console
(spec 042), but not in what the assessor hands over. When this spec is done the exported report
(JSON and HTML) carries, for every `model_artifact` target of the engagement, the same
comparison: which scanner ran, what both report, what only one reports, what cannot be compared.

The report adds nothing to the comparison and decides nothing: each entry is the answer of
`consensus.consensus` for that target, taken in the same request as the findings and the pin.

## User story

As an assessor I hand the client a report on a supplier's model. It says which findings both
scanners back and which rest on one tool alone, and it says so plainly when one scanner never
ran, so nobody reads one tool's silence as a second opinion.

## Interface

- **Report JSON** (`GET /api/engagements/{id}/report`): a new top-level key
  `scanner_consensus`, a list with one entry per `model_artifact` target, oldest target first.
  An entry is the response of spec 041 (`target_id`, `scanners`, `complete`, `subjects`,
  `not_comparable`, `summary`; times as RFC 3339 UTC) plus `digest`, the target's content
  digest from its spec. An engagement without such a target has `[]`.
- **Report HTML** (`GET …/report.html`): a section "Model scanners compared" after the findings,
  one block per entry, with the wording of the console (spec 042): per scanner its version and
  the end of its latest succeeded run or `no succeeded run`; the notice when it is not a
  comparison; the subjects with one severity column per scanner and the agreement (`both`,
  `only <scanner>`, `unconfirmed`); the findings that cannot be compared; the counts when the
  comparison is complete. No section when the list is empty.
- Nothing else changes: `evidence` (root, count, verify), the audited export and
  `POST …/report/verify` are as in spec 013.

## Behaviour and rules

1. **One answer.** The entry for a target equals what `GET …/targets/{id}/scanner-consensus`
   returns at that moment. The report derives no agreement of its own.
2. **Silence is not a second opinion.** With `complete: false` the HTML shows the notice first,
   no subject reads as agreed or as reported by one scanner only, and no counts are shown.
3. **A model that was never scanned is listed.** It appears with both scanners at
   `no succeeded run`: a report that leaves it out would read as "nothing found".
4. **The finding ids are the report's.** A `finding_id` in the comparison is a canonical
   finding and is in the report's `findings`. Both are read from one read-only snapshot
   (a `REPEATABLE READ` transaction), so a run that finishes during the export is in both or
   in neither. The export holds one database connection at a time: the request's transaction
   is ended before the snapshot opens and the snapshot is closed before the pin is read, so
   concurrent exports cannot starve the pool. The pin is read as before, on the request's
   session.
5. **Text from a model is text.** Member, name, titles and rule ids are escaped in the HTML.
6. **Empty is said precisely.** With both scanners run and no subject the HTML says "Both
   scanners ran and neither reports an import.", unless findings are listed as not comparable:
   then "Both scanners ran and report nothing that can be compared.", because such a finding
   may be an import stored before subjects existed. The console says the same (spec 042).
7. **Invariant.** Building the report reads; apart from the audited export (spec 013) it writes
   nothing. The pin is taken exactly as before and does not cover or depend on the comparison.

## Acceptance criteria

- [x] The JSON report of an engagement with a model both scanners ran on carries the entry the
      API returns for that target, with its digest, and its finding ids are in `findings`.
- [x] The HTML report shows the subjects with per-scanner severities and the agreement, the
      not-comparable findings and the counts.
- [x] With one scanner missing the HTML says it is not a comparison and shows no counts; a
      model never scanned is listed.
- [x] An engagement without a model target has `scanner_consensus: []` and no section.
- [x] Markup in a member, a name or a title appears escaped.
- [x] A run that finishes while the report is built is in the findings and in the comparison,
      or in neither.
- [x] An export never holds two database connections at once.
- [x] With both scanners run, no subject and a not-comparable finding, neither the report nor
      the console says that no import was reported.
- [x] The pin, the export audit entry and re-verification are unchanged (existing tests), and
      the export writes one audit row and nothing else.

## Test cases

Integration (`api/tests/test_scanner_consensus.py`, Postgres, fake runner):
`test_the_report_carries_the_comparison`, `test_the_report_says_when_it_is_not_a_comparison`,
`test_the_report_shows_model_text_as_text`, `test_the_report_writes_only_its_audit_row`,
`test_a_run_finishing_during_the_export_is_in_both_or_in_neither`,
`test_an_export_holds_one_connection_at_a_time`,
`test_the_report_does_not_say_no_import_over_findings_it_cannot_compare`.
Unit (`web/src/__tests__/scanner-consensus.test.tsx`): `does not say no import when findings
could not be compared`.
Integration (`api/tests/test_report.py`): `test_report_json` also checks the empty list and the
absent section.
Security: the escaping test; the export's write test.

## Out of scope

- A comparison in the Navigator layer or in campaign diffs.
- Signing or pinning the report body itself (the pin covers the evidence ledger, ADR-0007).
- AI-BOM, the guardrail harness: the next stories of sprint 9.
