# Spec 042 — The scanner comparison in the console

Sprint 9, story S9-7. Depends on: 041 (the comparison in the API), 038 and 039 (stored-content
targets and their runs in the console), 015 (the runs panel). Packages: `web/src/`, `docs/`. No
API change.

## Goal

The comparison of the two model scanners (spec 041) is an API answer. When this spec is done the
console shows it: for every `model_artifact` target of an engagement, which scanner has run,
what both report, what only one reports, and what cannot be compared.

The console adds nothing to the answer and decides nothing: it shows what
`GET …/targets/{id}/scanner-consensus` returns.

## User story

As an ML platform engineer I ran both scanners on a supplier's model from the console. On the
same page I see what both flag and what only one flags, and I can tell at a glance when the
picture is not a comparison yet because one scanner has not run.

## Interface

- **`api.scannerConsensus(engagementId, targetId)`** returns `ScannerConsensus` (the response
  of spec 041: `target_id`, `scanners`, `complete`, `subjects`, `not_comparable`, `summary`).
- **Panel** `ScannerConsensusPanel` on the engagement page, under the runs: one block per
  `model_artifact` target (labelled as in the launcher, spec 038). The panel is not shown for
  an engagement without such a target. Each block shows:
  - per scanner: its name, the version and end time of its latest succeeded run, or
    `no succeeded run`;
  - while `complete` is false: a notice that this is not a comparison yet, naming the scanners
    without a run;
  - a table of the subjects: member, name, one column per scanner with the severity it reports
    or `—`, and the agreement: `both` (the API's `all`), `only <scanner>`, or `unconfirmed`;
  - the findings that cannot be compared, by scanner, rule and title;
  - one summary line with the counts.

## Behaviour

1. **What is shown is the API's answer.** The agreement of a subject is the API's field; the
   console does not derive it from the columns. An agreement it does not know is shown as is.
2. **Not complete is said first.** With `complete: false` the notice stands above the table,
   and no subject is shown as agreed or as reported by one scanner only.
3. **Empty is said, not left blank.** With both scanners run and no subject: "Both scanners ran
   and neither reports an import." When findings are listed as not comparable, it says "Both
   scanners ran and report nothing that can be compared.": such a finding may be an import
   stored before subjects existed (changed with spec 043, review of #113). With no run at all,
   only the notice.
4. **It follows the runs.** When a run of the engagement reaches a final state, the comparison
   is read again (the runs panel already refreshes the ledger and the findings then). A run
   counts when the panel first sees it final, also when it was never seen queued or running; the
   runs already final on the first load do not count.
5. **Text from a model is text.** Member and name come from the scanned file (cleaned and cut
   by the adapters, spec 036). They are rendered as text, never as markup.
6. **Errors are shown per target.** A failed request shows the API's message for that target;
   the other targets' blocks are unaffected.
7. **Invariant.** The panel only reads. It starts no run and changes no finding.

## Acceptance criteria

- [x] The panel shows, for a model with both scanners run, each subject with the per-scanner
      severities and the API's agreement, the not-comparable findings and the summary.
- [x] With one scanner missing, the notice names it and every subject reads `unconfirmed`.
- [x] An engagement without a `model_artifact` target shows no panel and sends no request.
- [x] When a run finishes, the comparison is requested again.
- [x] Markup in a member or name is shown as text; a failed request shows the API's message.

## Test cases

Unit (`web/src/__tests__/scanner-consensus.test.tsx`): `shows what both scanners report and
what only one does`, `says first when it is not a comparison yet`, `says when both ran and
found nothing`, `does not say no import when findings could not be compared`, `shows no panel
without a model target`, `shows markup from a model as text`,
`shows the API's error for one target and the other target's comparison`.
Unit (`web/src/__tests__/runs.test.tsx`): the finished-run refresh also invalidates the
comparison.
Security: the markup test; the panel has no control that writes.

## Out of scope

- The comparison in the exported report: its own story (the report is pinned to the ledger and
  re-verified, spec 013, so it is reviewed on its own).
- Links from a subject to its findings in the inbox; filters.
- AI-BOM, the guardrail harness: the next stories of sprint 9.
