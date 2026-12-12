# Spec 041 — What both model scanners report, and what only one does

Sprint 9, story S9-6. Depends on: 036 and 037 (ModelScan and its runs), 040 (ModelAudit), 005
(the findings store: one row per run and finding). Packages: `adapters/modelscan/`,
`adapters/modelaudit/`, `api/src/khandaq/`, `api/tests/`, `docs/`.

## Goal

Two scanners read the same stored model (specs 037 and 040). Their findings sit in one inbox,
but nothing says which of them agree. When this spec is done:

- Each scanner's finding about an import the model would make carries a **subject**: the member
  it is in and the name it imports, in a form that is the same for both tools.
- `GET /api/engagements/{id}/targets/{target_id}/scanner-consensus` compares the latest
  succeeded run of each scanner on a `model_artifact` target and answers, per subject, whether
  both scanners report it or only one, and which findings have no counterpart to compare with.
- The answer says plainly when it is not a consensus at all: one scanner has not run.

This is a read-only view over stored findings. No finding is merged, re-fingerprinted or
changed, and nothing about runs, the scope lock, the audit log or the ledger changes.

## User story

As an ML platform engineer I ran two scanners on a supplier's model. I want to see at a glance
what both of them flag, so I know what to treat as established, and what only one flags, so I
know what to look at myself.

## Interface

- **Finding field** `x-khandaq.subject` (both adapters, optional):
  `{"kind": "unsafe-import", "member_sha256": <64 hex>, "name_sha256": <64 hex>}`.
  `member_sha256` is the SHA-256 of the file or archive member as the tool names it
  (`model.zip:archive/data.pkl`); `name_sha256` is the SHA-256 of the JSON array
  `[module, name]` as the tool reports them. ModelScan sets it on every finding (each is an
  operator of a module); ModelAudit sets it when the issue names a module and a name.
  The field is outside `locations`, so no fingerprint changes (ADR-0013).
- **Route** `GET /api/engagements/{engagement_id}/targets/{target_id}/scanner-consensus`, any
  member of the engagement. `404` for a target of another engagement, `409` for a target that
  is not a `model_artifact`. Response `ScannerConsensusOut`:
  - `target_id`;
  - `scanners`: one entry per registered scanner (an offline adapter of phase
    `08-supply-chain` that is handed the model only), by name: `adapter`, and its latest
    succeeded run on this target as `run_id`, `adapter_version`, `ended_at`, or nulls;
  - `complete`: true when every scanner has such a run;
  - `subjects`: one entry per subject reported by at least one of those runs: `member`,
    `name` (as shown in the finding), `reported_by` (per scanner: `finding_id` of the canonical
    finding, `severity`), and `agreement`: `all` when every scanner reports it, `only` when
    some do not, `unconfirmed` when `complete` is false;
  - `not_comparable`: findings of those runs without a subject (`adapter`, `finding_id`,
    `rule_id`, `severity`, `title`): one tool's own rule, with nothing to compare it to;
  - `summary`: counts `agreed`, `only` (per scanner), `not_comparable` (per scanner).

## Behaviour

1. **Same subject, by digest.** Two findings are about the same thing when their
   `member_sha256` and `name_sha256` are equal. The shown names are cut and cleaned (specs 036,
   040) and are never used to match: two names that look alike stay two subjects.
2. **Latest succeeded run, per scanner, on this target.** A failed, rejected or running run
   reports nothing that can be compared. Both runs are on the same stored content: the target's
   digest is fixed and its content is write-once (spec 034).
3. **No run is not agreement.** While a scanner has no succeeded run on the target, `complete`
   is false and every subject is `unconfirmed`: the other scanner's silence means nothing.
4. **Disagreement is a result, not an error.** `only` says one scanner reports what the other
   does not. Why (another list of unsafe names, another view of the format) is for the assessor;
   the response names the tool versions so the comparison can be read for what it is.
5. **What is not comparable is listed, not hidden.** A finding without a subject (ModelAudit's
   structural checks, or a finding stored before this spec) is in `not_comparable`. A run from
   before this spec therefore shows its findings there until the scanner is run again.
6. **The view reads.** It writes no audit entry, creates no finding and changes none; the
   canonical findings, their fingerprints and their triage state are untouched.
7. **Invariant.** A member of another engagement gets `403`/`404` as for every engagement route;
   the view returns nothing about a target outside the engagement.

## Acceptance criteria

- [x] Both adapters emit the subject for the same import in the same member with equal digests
      (tested on the synthetic samples with both real tools' recorded reports).
- [x] No fingerprint of an existing fixture's finding changes (the subject is outside the
      locations).
- [x] With a succeeded run of both scanners: a subject both report is `all`, one only one
      reports is `only`, a finding without a subject is in `not_comparable`, and the summary
      counts them.
- [x] With one scanner's run missing or failed: `complete` is false and every subject is
      `unconfirmed`.
- [x] The latest succeeded run is used; an older run's findings do not appear.
- [x] `404` for another engagement's target, `409` for a target that is not a model, `403` for
      a non-member; the route writes nothing.

## Test cases

Adapters (`adapters/modelscan/tests/test_contract.py`, `adapters/modelaudit/tests/
test_contract.py`): `test_a_finding_names_its_subject`; in `adapters/modelaudit/tests/
test_contract.py` also `test_both_scanners_name_the_same_subject_for_the_same_import` (reads
the ModelScan fixture and wrapper too) and `test_an_issue_without_a_module_and_name_has_no_subject`.
API (`api/tests/test_scanner_consensus.py`, Postgres, findings stored through the run path with
a fake runner): `test_what_both_report_and_what_only_one_does`,
`test_one_scanner_alone_is_not_a_consensus`, `test_the_latest_succeeded_run_counts`,
`test_names_that_look_alike_are_two_subjects`, `test_only_a_model_of_this_engagement`,
`test_the_view_writes_nothing`.
Security: the access tests above; the fixtures and findings are synthetic.

## Out of scope

- The view in the console and in the exported report: the next story.
- Merging the two tools' findings into one canonical finding (the equivalence table,
  ADR-0013): it changes fingerprints of stored findings and needs a migration; a decision for
  when the view has been used.
- AI-BOM, the guardrail harness: the next stories of sprint 9.
