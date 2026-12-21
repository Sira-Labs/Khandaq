# Spec 054 — The detections in the console

Sprint 11, story S11-3. Depends on: 053 (the detection routes and `DetectionOut`), 049 (the traces
and their spans, `getTrace`), 050 (the traces panel the detections sit beside), 002 (engagement
members and their roles), 008 (the session's CSRF token and the API client). Packages:
`web/src/`, `docs/`. No API change, no schema change, no change to the detection routes, the
trace routes, the timeline, the scope lock, the audit log or the ledger.

## Goal

Spec 053 gave an engagement member the detection routes — a canonical finding linked to one span
of the imported traces — but they could only be reached with a hand-made request. When this spec
is done the engagement page has a **Detections block**, next to the traces: the engagement's
recorded detections listed newest first exactly as the API answers them (finding rule id and
title, span name, status, start time and model, note, who recorded it and when), an owner or
operator records a new detection by choosing a finding, a trace and one of its spans and an
optional note, and removes a wrong link. The finding's detail in the Findings page shows that
finding's detections. Every verdict is the API's: the console lists, sends and shows the API's
refusals with their status and message; it never decides whether a link is allowed, trims a
note or re-sorts a list.

## User story

As an incident responder on an engagement, I open the engagement page, pick a finding and the
span of an imported trace in which it was observed at runtime, add a short note and record the
detection; later I see every detection of the engagement — and of a finding — and remove one that
was linked to the wrong span.

## Interface

- **`Detection`** (the `DetectionOut` of spec 053): `detection_id`, `engagement_id`, `finding_id`,
  `rule_id` (nullable), `title` (nullable), `trace_id`, `span_id`, `span_name`, `span_status`,
  `span_started_at`, `span_model` (nullable), `note` (nullable), `detected_by`,
  `detected_by_email` (nullable), `detected_at`.
- **`DetectionIn`**: `{finding_id, trace_id, span_id, note?}`.
- **API client (`api.ts`)**:
  - `listDetections(engagementId, findingId?)` — `GET /api/engagements/{id}/detections`, with
    `finding_id` URL-encoded in the query when given (both a Langfuse id with a slash and a
    hex id work); without it no query string. Resolves to `Detection[]` in the API's order.
  - `recordDetection(engagementId, body)` — `POST /api/engagements/{id}/detections` with the
    JSON body, the CSRF header as every mutation; resolves to the recorded `Detection`.
  - `removeDetection(engagementId, detectionId)` — `DELETE /api/engagements/{id}/detections/{id}`
    (the id URL-encoded in the path), the CSRF header; resolves to `undefined` (204).
  - A non-2xx answer throws `ApiError` with the API's status and `detail` message.
- **`mayWrite(me, members)`** — the role helper of spec 052, moved to `web/src/roles.ts` and
  exported as `mayImport` from the trace import module for its existing callers: `true` for an
  org `admin`; `false` for an org `read_only` user; otherwise the member row with
  `user_id === me.id` must have role `owner` or `operator` (no row, no members answer → `false`).
- **`DetectionsPanel({engagementId, state})`** in `web/src/components/DetectionsPanel.tsx`,
  rendered on the engagement page after the traces panel and keyed on the engagement (as the
  traces panel is, so a filter of one engagement is never sent for another).
  - Section `aria-label="Detections"` with heading `Detections`.
  - **List.** `api.listDetections(engagementId, findingFilter || undefined)` under
    `["detections", engagementId, findingFilter]`. Rows (`data-testid="detection-row"`) in the
    API's order, each showing: the finding (`<rule_id> — <title>`, the rule id alone when the
    title is null), the span (`<span_name>`), the span status, the span start time (the shared
    `formatTime`), the span model (or `—`), the trace and span ids in a monospaced line, the note
    when present, and `recorded by <detected_by_email ?? detected_by> · <formatTime(detected_at)>`.
    A `Remove` button (`aria-label="Remove detection <span_name>"`) on each row while the signed-in
    user may write and the engagement is not closed; its mutation calls
    `api.removeDetection(engagementId, detection.detection_id)` and, on success, invalidates
    `["detections", engagementId]` (every filter); a refusal shows
    `Could not remove the detection (<status>): <message>` for an `ApiError` (else
    `Could not remove the detection: <message>`) in a `role="alert"` line. Empty answer: "No
    detections recorded."
  - **Finding filter.** A select (`aria-label="detection filter"`) offering `all findings` and
    each canonical finding of `api.listFindings(engagementId)` as `<rule_id> — <title>` (value
    `finding.id`). Choosing one reads the list with `finding_id`; the list shows only the API's
    answer and is never filtered again by the console.
  - **Record form** (shown only when `mayWrite` holds, the role is known and the state is not
    `closed`): selects `detection finding` (the same canonical findings), `detection trace`
    (the imported traces of `api.listTraces(engagementId)`, value and label the `trace_id` as
    sent) and `detection span` (the spans of the chosen trace from `api.getTrace`, value
    `span.span_id`, label `<span.name> · <span.status> · <formatTime(span.started_at)>`), a
    textarea `detection note` (optional, placeholder "note (optional, at most 2000
    characters)") and the button `Record detection` (`Recording…` while pending). The span
    select is disabled until a trace is chosen; choosing another trace clears the span choice.
    The button is disabled while pending or until a finding, a trace and a span are chosen.
  - On submit `api.recordDetection(engagementId, {finding_id, trace_id, span_id, note})` — the
    note is sent as typed when not blank, omitted when blank — and on success: the note is
    cleared, a `role="status"` line (`data-testid="detection-result"`) reads
    `Recorded detection <detection_id> for <rule_id> on <span_name>.` from the API's answer, and
    `["detections", engagementId]` is invalidated (a pending read is cancelled first, as the
    import form does).
  - Failure: `role="alert"` — `Detection refused (<status>): <message>` for an `ApiError`,
    `Recording failed: <message>` otherwise; the form keeps its choices and note so it can be
    sent again; a change of any input clears the previous error and result.
  - A user who may not write reads "Recording detections needs the engagement owner or operator
    role." A closed engagement shows "A closed engagement takes no detections." instead of the
    form, and no `Remove` button. While the role cannot be established (the `me` or members read
    is pending or failed) neither the form nor a message is shown; the list is still shown.
- **`DetectionsForFinding({engagementId, findingId})`** — the finding's detections in the finding
  drawer of the Findings page: `api.listDetections(engagementId, findingId)` under
  `["detections", engagementId, findingId]`, read-only, each row the finding's `span_name`,
  `span_status`, span start time, `note` when present and who/when; "No detections recorded for
  this finding." when empty.

## Behaviour

1. **The API decides everything.** The list is rendered in the order the API sent it; every
   row's fields are the `DetectionOut` values as sent; the console never re-sorts, filters or
   joins a detection itself. The canonical findings offered in the selects are the findings list
   answer (the API lists canonical findings only, spec 005); a finding that is not canonical is
   still the API's 422 to refuse.
2. **The console sends only the ids and the note.** `recordDetection` sends `finding_id`,
   `trace_id`, `span_id` as the three selects' values — the trace id exactly as the trace list
   sent it — and the note as typed when not blank. The console does not fold case, trim or limit
   the note: the API's rules (spec 053 §3, §5) answer.
3. **Only an owner or operator writes.** The record form and the `Remove` buttons are gated by
   `mayWrite` (an org admin, or a member with role `owner` or `operator`; an org `read_only` user
   never), mirroring the API; a role lost meanwhile surfaces as the API's 403 message. The list
   and the finding's detections are readable by every member.
4. **A closed engagement is read-only.** No form, no `Remove` button; the list stays readable.
5. **The list catches up.** After a successful record or removal a pending read of
   `["detections", engagementId]` (any filter) is cancelled and the key is invalidated: the list
   is read again from the API. Nothing is inserted or spliced by the console.
6. **Untrusted text is text.** Finding titles, rule ids, span names, notes, trace and span ids
   and the API's messages are rendered as React text, never as markup.
7. **Nothing else changes.** The traces panel of spec 050, its import form (spec 052), the
   timeline, the evidence ledger, the report, the run lifecycle and every API route are
   untouched; `mayImport` keeps its export and its meaning for the import form.

## Acceptance criteria

- [x] The detections list shows the API's rows in the API's order with finding rule id/title,
      span name, status, start time, model, note, recorder and time; an empty answer reads "No
      detections recorded."
- [x] The finding filter reads the list with `finding_id` (URL-encoded) and shows the API's
      answer as sent; "all findings" reads without the parameter.
- [x] Only an effective owner or operator sees the record form and the `Remove` buttons; an org
      admin does; a viewer and an org `read_only` user read the role sentence and no form; while
      the role is unknown neither form nor message is shown and the list stays visible.
- [x] A closed engagement shows "A closed engagement takes no detections." instead of the form
      and no `Remove` button.
- [x] Recording sends `{finding_id, trace_id, span_id, note}` (note omitted when blank) to the
      detection route with the CSRF header; the span list comes from the chosen trace's spans;
      changing the trace clears the span choice; the button is disabled until all three are
      chosen.
- [x] A successful record clears the note, shows `Recorded detection <id> for <rule_id> on
      <span_name>.` and reads the detections list again (cancelling a pending read first); a
      409 or 422 refusal is shown with the API's status and message and the note is kept.
- [x] Removing sends the DELETE with the CSRF header, reads the list again on success and shows
      a refusal with the API's status and message.
- [x] The finding drawer lists that finding's detections read-only, or says none are recorded.
- [x] `pnpm lint` and `pnpm test` are green; `make lint` and `make test` are unchanged (no API
      change).

## Test cases

Unit / component (`web/src/__tests__/detections.test.tsx`):
`lists the API's detections in the API's order with their finding, span and note`,
`reads the list again with the finding filter and shows the API's answer as sent`,
`shows the record form and Remove only to an owner or operator, and says so to the others`,
`shows no form while the role cannot be established and still lists the detections`,
`a closed engagement takes no detection and offers no Remove`,
`records a detection with the chosen finding, trace, span and note`,
`keeps the note and shows the API's refusal for a duplicate link or an over-long note`,
`removes a detection, reads the list again and shows a refusal`,
`a finding drawer lists that finding's detections read-only, or says none are recorded`.
API client (`web/src/__tests__/api.test.ts`):
`listDetections, recordDetection and removeDetection call the detection routes`.
Page (`web/src/__tests__/engagement.test.tsx`):
`resets the detections panel's filter when the engagement changes`.

## Out of scope

- Recording a detection from the incident timeline or from the trace's span rows.
- Detections in the incident timeline, in the exported report, in the AI-BOM or sealed into the
  ledger.
- Editing a recorded detection's note (remove and record again) and hiding removed rows.
- A paging or a limit control for the detections list (the API's default of 200 applies).
