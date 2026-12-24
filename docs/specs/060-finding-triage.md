# Spec 060 — Finding triage: an analyst sets a finding's status

Sprint 12 follow-up, story S12-6 (the gap "no finding triage" the operator guide records, spec
059 §5). Depends on: 005 (the findings inbox), 003 (dedup: canonical findings), the audit log
(doc 04). Packages: `api/src/khandaq/findings.py` (new), `api/src/khandaq/routers/findings.py`
(new), `api/src/khandaq/routers/runs.py` (the inbox's filter),
`api/src/khandaq/validation_errors.py`
(new, app-wide), `api/tests/`, `docs/`. No migration: `findings.status` exists since spec 001.
No change
to the scope lock, the evidence ledger, fingerprints or dedup.

## Goal

A finding has a `status` (`open` since it was stored), the domain model names five values and
doc 04 gives triage to the `analyst` role, but no route changes it: every finding of every
engagement reads `open` for ever, in the inbox, the report and the AI-BOM. When this spec is
done an analyst or owner sets a canonical finding's status through the API, each change is in
the audit log with the status before and after, and the inbox can be filtered by status.

The console control is the next story (spec 061).

## User story

As an analyst I work through an engagement's findings: this one is a false positive of the
tool, that one the client has fixed, a third the client accepts. I record that, so the report I
export says what is still open, and the owner can see later who decided what.

## Interface

- **Statuses**: `open`, `triaged`, `accepted_risk`, `fixed`, `false_positive` — the values the
  `ck_findings_status` constraint admits since spec 001 and the AI-BOM maps (spec 044). The
  domain model (doc 02) showed two of them with hyphens; it is corrected to the stored
  spelling.
- **`PATCH /api/engagements/{id}/findings/{finding_id}`** — roles `owner`, `analyst` (an org
  admin acts as owner). Body `{status, note?}`:
  - `status` — one of the five. Anything else → 422.
  - `note` — optional; trimmed; blank counts as absent; at most 500 characters, no NUL and
    no unpaired surrogate, otherwise 422 with a fixed message that does not repeat the note. It
    is the reason for the change and is stored in the audit entry only,
    where the engagement's owners read it.
  - 200: the finding as the inbox returns it (`FindingOut`), with the new status.
  - 404: no such finding in this engagement (also for a finding of another engagement).
  - 409: the finding is a duplicate (`canonical` false): the answer names the canonical
    finding to triage. 409 too when the engagement is closed.
  - 403: a `viewer` or `operator`, or no member.
- **`GET /api/engagements/{id}/findings?status=<status>`** — the inbox restricted to one
  status; combinable with `severity`. An unknown status → 422.
- **Audit action `finding.triaged`**, detail `{finding_id, before, after, note?}`.

## Behaviour and rules

1. **Any status can follow any other.** Triage is a judgement that may be revised: `fixed` can
   go back to `open`. The audit log holds the history.
2. **Every change is audited, in the same transaction.** The status and its `finding.triaged`
   entry commit together or not at all. Setting the status a finding already has changes
   nothing and writes no entry (200, the finding as it is).
3. **Only the canonical finding is triaged.** It is the one the inbox, the report and the
   AI-BOM show; its duplicates follow it by `dedup_of` and carry no status of their own that
   anyone reads.
4. **Only the status changes.** The finding's body, fingerprint, severity, evidence references
   and `canonical` flag are what the run produced and stay as they are; dedup of later runs is
   unaffected (a later sighting of a `fixed` finding is still a duplicate of it; whether a
   fixed finding came back is the campaign diff's answer, spec 018).
5. **A closed engagement is a record.** Its findings take no new status (409), like its scope.
6. **One spelling.** The API takes and answers the stored values. A hyphenated
   `accepted-risk` or `false-positive` is an unknown status (422), not an alias.
7. **A malformed request is always told so.** A body the request model refuses (a list for
   `note`, no `status`) is answered by FastAPI with the rejected input repeated. Text with an
   unpaired surrogate cannot be encoded into that answer, which made the request a 500. The
   application now answers every request-validation error itself, with the same body and
   each unpaired surrogate replaced by U+FFFD. A number a JSON response cannot carry (`1e400`,
   `NaN`) is written as text; should an input still not be writable, the answer is the 422
   without the inputs (type, place and message of each error). This applies to all routes: the
   defect was not
   particular to triage, and an ordinary validation error reads exactly as before.
8. **Invariants.** The change is made under the engagement's advisory lock
   (`ledger.lock_engagement`), the one a run takes while it stores its findings and the one
   closing takes, so two analysts' changes are audited in the order they applied, each with
   the status it really replaced, and a triage waits for such a run instead of deadlocking
   with it. Triage takes no row lock on the engagement: a run's new finding needs a key-share
   lock on that row (review of #135). The note is the
   analyst's text: it is stored in the audit detail only. No finding response carries it; it is
   read where the audit log is read (`GET …/audit`, the engagement's owners and org admins).

## Acceptance criteria

- [x] An analyst and an owner set each of the five statuses; the inbox and the report show
      the new one.
- [x] Each change writes one `finding.triaged` entry with `before` and `after` (and the note
      when given); an unchanged status writes none.
- [x] A viewer, an operator and a non-member are refused (403) and change nothing.
- [x] An unknown status, an over-long note, one with a NUL or an unpaired surrogate → 422
      (never a 500, and the answer does not repeat the text); a duplicate, a closed
      engagement → 409; another engagement's finding → 404. None of them writes anything.
- [x] `?status=` filters the inbox; an unknown value → 422.
- [x] Body, fingerprint, severity and `canonical` are unchanged by a triage; the ledger is
      unchanged.
- [x] The statuses the API takes are exactly those the schema's constraint admits and the
      AI-BOM maps.

## Test cases

Integration (`api/tests/test_finding_triage.py`, Postgres, synthetic findings):
`test_an_analyst_sets_each_status_and_it_is_audited`,
`test_the_same_status_changes_nothing_and_writes_no_entry`,
`test_only_an_analyst_or_owner_may_triage`,
`test_what_is_refused_writes_nothing`,
`test_text_that_cannot_be_stored_is_a_422_and_never_a_500` (also the bodies the request
model refuses), `test_a_duplicate_names_its_canonical_finding`,
`test_a_closed_engagement_takes_no_triage`, `test_the_inbox_filters_by_status`,
`test_another_engagements_finding_is_not_found`, `test_triage_changes_only_the_status`,
`test_the_report_shows_the_status`,
`test_the_statuses_are_the_ones_the_schema_and_the_bom_know`.
Unit (`api/tests/test_validation_errors.py`):
`test_strings_lose_their_unpaired_surrogates_and_nothing_else`,
`test_a_malformed_request_with_a_surrogate_is_a_422_not_a_500`,
`test_non_finite_numbers_become_text_and_finite_ones_stay`,
`test_a_malformed_request_with_a_number_json_cannot_carry_is_a_422_not_a_500`,
`test_what_still_cannot_be_written_is_answered_without_the_input`,
`test_an_ordinary_validation_error_is_answered_as_before`.
Security: the role test; the "writes nothing" test; the note is in no finding response
(it is in the audit log, which owners read).

## Out of scope

- The console control (spec 061), bulk triage, assignment, comments on a finding.
- A stored status history readable outside the audit log.
- Reopening a `fixed` finding automatically when a later run finds it again.
