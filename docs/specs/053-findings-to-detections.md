# Spec 053 — Findings to detections: runtime spans linked to findings

Sprint 11, story S11-2. Depends on: 002 (engagement, roles, audit log), 049 (the trace tables,
the span read rules). Packages: `api/src/khandaq/detections.py`,
`api/src/khandaq/routers/detections.py`, `api/src/khandaq/models.py`,
`api/src/khandaq/schemas.py`, `api/src/khandaq/main.py`, one migration, `api/tests/`, `docs/`. No
change to the scope lock, the audit log's shape, the evidence ledger, the run lifecycle, the
report, the trace routes or the console.

## Goal

An engagement's findings come from scans and its imported traces from runtime telemetry, and
nothing yet joins the two. When this spec is done an engagement member can record a **detection**:
a statement that one canonical finding was observed in one span of the engagement's imported
traces. A detection names the finding, the span (trace id, span id, name, status, start time,
model), who recorded it, when, and an optional note of at most 2,000 characters. Members list the
detections of an engagement (optionally of one finding) and an owner or operator removes a wrong
link. A closed engagement takes no new detection and no removal. No prompt or completion text is
stored, audited or returned: whether a runtime call is the one a finding describes is an analyst's
judgement, so the link is an analyst's record, not a digest guess.

## User story

As an incident responder on an engagement, I read the incident timeline, recognise the runtime
call in the imported trace that exercised one of the engagement's findings, and record it as a
detection on that finding, so that the engagement shows which findings were observed at runtime
and on which calls — without copying prompt text into Khandaq.

## Interface

- **Table `incident_detections`** (migration `0018_incident_detections`): one row per recorded
  link.
  - `id` (Text PK, `det_…`), `engagement_id` (FK `engagements.id`, not null), `finding_id`
    (not null), `trace_id` (not null), `span_id` (not null), `note` (Text, nullable),
    `detected_by` (FK `users.id`, not null), `created_at` (timestamptz, not null).
  - Foreign keys that keep both ends inside the engagement: `(engagement_id, finding_id)` →
    `findings(engagement_id, id)` (`fk_incident_detections_finding`, over `uq_findings_engagement_id`),
    `(engagement_id, trace_id, span_id)` → `incident_spans(engagement_id, trace_id, span_id)`
    (`fk_incident_detections_span`, over `uq_incident_spans_trace_span`).
  - Unique `uq_incident_detections_link (engagement_id, finding_id, trace_id, span_id)` — one
    detection per finding per span. Check `ck_incident_detections_note`
    (`note IS NULL OR (char_length(note) BETWEEN 1 AND 2000 AND btrim(note) <> '')` — no blank
    note is stored). Index
    `ix_incident_detections_engagement_created (engagement_id, created_at)`.
  - Downgrading past 0018 refuses while any `incident_detections` row exists
    (`RuntimeError`, "recorded detections").
- **`POST /api/engagements/{engagement_id}/detections`** — role `owner` or `operator`. Body
  `DetectionIn`: `{finding_id, trace_id, span_id, note?}` (the three ids non-empty strings;
  `note` optional, null or string). `201` with `DetectionOut`:
  ```json
  {"detection_id": "det_…", "engagement_id": "eng_…", "finding_id": "fnd_…",
   "rule_id": "test.rule", "title": "…", "trace_id": "…", "span_id": "…",
   "span_name": "chat gpt-4o", "span_status": "error",
   "span_started_at": "2026-12-19T10:00:00Z", "span_model": "gpt-4o",
   "note": "…", "detected_by": "usr_…", "detected_by_email": "owner@…",
   "detected_at": "2026-12-21T10:00:00Z"}
  ```
  (`note`, `span_model`, `rule_id`, `title` may be null.) An accepted detection writes **one audit
  entry** `detection.recorded` with `{detection_id, finding_id, trace_id, span_id}` — never the
  note.
- **`GET /api/engagements/{engagement_id}/detections`** — any member. Query parameters:
  `finding_id` (optional; narrows the list to that finding), `limit` (integer 1..500, default
  200). `200` with a list of `DetectionOut`, newest recorded first (`created_at` descending, then
  `id` descending), at most `limit` rows.
- **`DELETE /api/engagements/{engagement_id}/detections/{detection_id}`** — role `owner` or
  `operator`. `204` with no body; writes one audit entry `detection.removed` with
  `{detection_id, finding_id, trace_id, span_id}` (never the note).

## Behaviour

1. **One finding, one span, same engagement.** Both ends are foreign keys over the engagement's
   composite keys, so the database itself refuses a link to a finding or a span of another
   engagement. The route answers **404** `finding not found in this engagement` for a finding id
   that is not this engagement's canonical-or-duplicate finding, and **404** `span not found in
   this engagement` for a `(trace_id, span_id)` the engagement has not stored.
2. **Only a canonical finding is linked.** A non-canonical (duplicate) finding is **422** naming
   the canonical finding it records (`a duplicate finding cannot be linked; link its canonical
   finding fnd_…`). The canonical finding itself carries no `dedup_of`.
3. **The span is found as the trace read finds it, exact first.** An exactly stored `trace_id`
   wins. Only when this engagement has no span with that exact id does a 32-hex id fold case (spec
   049: an OTel id pasted uppercase finds the trace): one stored id that differs only by case
   matches; two stored ids that differ only by case (Langfuse keeps ids as exported) make the
   link ambiguous — **422** (`trace_id matches several stored traces; use the exact stored id`).
   Any other id is compared as given. The stored `trace_id` is what the detection records, so a
   link made with an uppercase id lists the stored one.
4. **A blank id or a NUL is a 422, never a 500.** A blank (empty or whitespace-only) `finding_id`,
   `trace_id` or `span_id` is **422**; one holding a NUL is **422** before any query (PostgreSQL
   refuses a NUL in a text query).
5. **The note is trimmed and bounded.** Leading and trailing whitespace is stripped; an empty
   result is stored as `NULL`. More than 2,000 characters after trimming is **422**
   (`note is longer than 2000 characters`), and so is a note holding a NUL. The note is stored,
   returned and never audited.
6. **One link once.** A second `POST` for the same finding and span is **409**
   (`this finding is already linked to that span`); nothing is stored and nothing is audited. The
   duplicate is detected by the unique constraint (a raced second insert is refused the same way).
7. **A closed engagement is read-only.** `POST` and `DELETE` into a closed engagement are **409**
   (`a closed engagement takes no detections`) under the lock that closing takes, so a close that
   lands concurrently still refuses the write; `GET` stays open on a closed engagement. A refused
   write stores and audits nothing.
8. **Roles.** `owner` and `operator` record and remove a detection; every member (`viewer`
   included) reads them; a user without access to the engagement is **403** on every route (the
   engagement itself is **404** when it does not exist).
9. **Audited once, without text.** Every accepted `POST` records `detection.recorded` and every
   `DELETE` records `detection.removed`, each with `{detection_id, finding_id, trace_id, span_id}`
   and no other field. Refused writes record nothing; reads neither write nor audit.
10. **Listed newest first and bounded.** `limit` is 1..500 (default 200); an out-of-range or
    non-integer value is **422**. A blank or NUL `finding_id` filter is **422**; an unknown one
    returns an empty list. Each row carries the finding's `rule_id` and `title` and the span's
    `name`, `status`, `started_at` and `model`, joined for the read.
11. **Nothing else changes.** The trace import, the trace reads, the incident timeline, the report,
    the evidence ledger, the scope lock and the console are untouched: a detection is engagement
    metadata, not evidence, and no report pin covers it.

## Acceptance criteria

- [x] `POST …/detections` records a detection of a canonical finding and an imported span: `201`
      with the documented fields, the span's name/status/start time/model and the finding's
      rule id and title, and exactly one `detection.recorded` audit entry with the four ids and no
      note.
- [x] A finding or a span of another engagement, an unknown id or a duplicate finding gives 404
      or 422 as documented and stores and audits nothing.
- [x] A blank or NUL id is 422 (never a 500); a note is trimmed, blank becomes `null`, an
      over-long or NUL note is 422.
- [x] A second link of the same finding and span is 409 and stores and audits nothing.
- [x] A 32-hex `trace_id` in upper case links the stored span and records the stored (lower-case)
      id; a non-hex trace id is compared as given; two stored ids that differ only by case are
      linked by their exact ids, and an id matching neither exactly is 422.
- [x] `GET …/detections` lists newest first, filters by `finding_id`, honours `limit` (1..500,
      default 200) and refuses an out-of-range or non-integer limit and a blank or NUL filter;
      an unknown finding filter returns an empty list.
- [x] `DELETE …/detections/{id}` removes the link (204), writes `detection.removed`, and a second
      delete is 404; a link of another engagement is 404.
- [x] A closed engagement refuses `POST` and `DELETE` (409) and stores and audits nothing; reads
      stay open; a close landing during the write still refuses it.
- [x] A `viewer` reads and cannot record or remove (403); a stranger gets 403 on every route; an
      `operator` records and removes.
- [x] The schema constraints refuse a bad link: a cross-engagement finding or span, a duplicate
      link, a blank or over-long note; the revision moves to `0018_incident_detections`; the
      downgrade refuses while a detection exists and drops the table otherwise.
- [x] Unchanged: scope lock, ledger and pin, timeline, trace routes; `make lint` and `make test`.

## Test cases

Integration (`api/tests/test_detections.py`, Postgres; synthetic traces and findings only):
`test_a_detection_links_a_canonical_finding_and_an_imported_span`,
`test_a_detection_returns_the_span_and_the_finding_fields`,
`test_a_duplicate_or_another_engagements_finding_or_span_is_refused_and_stores_nothing`,
`test_a_duplicate_finding_cannot_be_linked`,
`test_a_blank_or_nul_id_is_refused_and_never_a_500`,
`test_the_note_is_trimmed_blank_is_null_and_an_over_long_or_nul_note_is_refused`,
`test_a_second_link_of_the_same_pair_is_refused`,
`test_an_uppercase_otl_trace_id_links_the_stored_span_and_records_it`,
`test_case_variant_trace_ids_resolve_exactly_or_are_refused`,
`test_the_detections_list_is_newest_first_filtered_and_bounded`,
`test_the_list_refuses_an_out_of_range_limit_and_a_blank_or_nul_finding_filter`,
`test_deleting_a_detection_removes_it_audits_it_and_a_second_delete_is_404`,
`test_a_closed_engagement_takes_no_detection_and_no_removal`,
`test_a_close_that_lands_during_the_write_refuses_it`,
`test_a_viewer_reads_but_cannot_record_or_remove_and_a_stranger_is_refused`,
`test_an_operator_records_and_removes_a_detection`,
`test_the_audit_entries_carry_the_ids_and_never_the_note`.
Schema (`api/tests/test_schema.py`): the revision moves to `0018_incident_detections`, and
`incident_detections` is in the expected tables. Migration (`api/tests/test_migrations.py`):
`test_0018_creates_the_detection_table_an_upgraded_install_lacks`.

## Out of scope

- The console: a detections list and a "record as detection" action on the timeline (follow-up
  story).
- Automatic matching of findings to spans by digest or time; detections in the incident timeline
  merge and in the exported report.
- Editing a recorded detection's note (remove and record again) and per-member private notes.
- Sealing detections into the evidence ledger.
