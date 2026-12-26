# Spec 061 — Finding triage in the console

Sprint 12, story S12-7. Depends on: 060 (the triage route, the inbox's `?status=` filter), 012
(the findings inbox), 002 (engagement roles). Packages: `web/src/`, `docs/`. No API change.

## Goal

Since spec 060 an analyst or owner can set a finding's status, but only through the API. The
console's findings inbox shows no status and has no control. When this spec is done the inbox
shows each finding's status, filters by it, and the finding's drawer lets an owner or analyst of
an open engagement set the status with an optional note.

The console decides nothing: the API checks the role, the status, the note and the engagement's
state on every request, and writes the audit entry. The console only hides a control the API
would refuse and shows the API's refusal when one comes anyway.

## User story

As an analyst I open the findings of an engagement, look at the ones still `open`, and mark one
`false_positive` with a sentence why, without leaving the console.

## Interface

- **`FINDING_STATUSES`** (`web/src/api.ts`): `open`, `triaged`, `accepted_risk`, `fixed`,
  `false_positive`, the API's stored spelling in the API's order.
- **`api.listFindings(id, severity?, status?)`**: adds `status=` to the query when given.
- **`api.triageFinding(id, findingId, status, note?)`**: `PATCH
  /engagements/{id}/findings/{findingId}` with `{status}` or `{status, note}`; answers the
  finding.
- **`mayTriage(me, members)`** (`web/src/roles.ts`): an org admin; otherwise the engagement's
  `owner` or `analyst`; never an org `read_only` user.
- **Inbox.** A second select "status filter" (`all statuses` + the five). Each row shows the
  finding's status next to its severity.
- **Drawer.** A `status` line. Below the details, for a user who may triage an open engagement,
  a form: a select "new status" preset to the finding's status, a text field "triage note"
  (optional, at most 500 characters) and the button "Set status".

## Behaviour

1. **Filter.** Choosing a status asks the API again with `status=`; it combines with the
   severity filter and applies before grouping by probe family. The console does not filter
   itself.
2. **Who sees the form.** Only when the role is known and `mayTriage` holds and the engagement
   is not closed. While the role or the engagement is still loading, nothing is shown. When
   one of those reads failed, "Could not check whether you may set a status" is shown with the
   error and a "Retry" that reads again. A user
   who may not triage reads "Setting a status needs the engagement owner or analyst role."; on
   a closed engagement, "A closed engagement takes no new status."
3. **Sending.** "Set status" is disabled while the chosen status is the finding's own, while a
   request runs, and while the note is longer than 500 characters (with the hint "A note is at
   most 500 characters."). A note of only blanks is not sent. The length is
   counted as the API counts it: the trimmed note, in characters (code points).
4. **After a change.** The drawer shows the finding the API answered, the note field is
   emptied, "Status set to <status>." is shown, and the inbox is read again, so a finding that
   no longer matches the status filter leaves the list while its drawer stays open. An answer that arrives after another
   finding was opened, or the drawer closed, changes neither.
5. **A refusal** (403, 404, 409, 422) is shown as "Could not set the status (<code>):
   <the API's message>". Nothing in the drawer changes.
6. **Invariants.** The note is sent to the API and kept nowhere in the console: it is not
   shown after sending and no response carries it (spec 060 rule 8). Finding text stays
   untrusted and is rendered as text. The console performs no write other than the one PATCH.

## Acceptance criteria

- [x] Each inbox row and the drawer show the finding's status.
- [x] The status filter asks the API with `status=`, alone and together with the severity.
- [x] An owner or analyst of an open engagement sets a status, with and without a note; the
      drawer shows the answered finding and the inbox is read again.
- [x] An operator, a viewer and an org read-only user see no form but the reason; an org admin
      sees the form without the members being read.
- [x] A closed engagement shows no form but the reason.
- [x] The API's refusal is shown with its code and message.
- [x] A note over 500 characters is not sent; a blank note is left out of the request.
- [x] A late answer leaves another finding's drawer and a closed drawer alone; a failed role
      or engagement read is said, with Retry.
- [x] `pnpm lint`, `pnpm test`, `pnpm build` pass.

## Test cases

Unit (`web/src/__tests__/roles.test.ts`): `mayTriage` for admin, read_only, owner, analyst,
operator, viewer, a non-member and unknown members.
Component (`web/src/__tests__/findings.test.tsx`): status on rows and in the drawer; the status
filter alone and with severity; the triage with a note, without one and with a blank one; the
drawer after a change and the re-read; the same status and the long note disable the button;
operator, viewer, read-only, admin, closed engagement; a 409 shown; nothing shown while the role
is unknown; a note of 500 characters outside the basic plane is sent, 501 not; a late answer
with another finding open and with the drawer closed; a failed members read with Retry and a
failed engagement read.
Security: the untrusted title still renders as text (existing test); no form for a role the API
refuses; the note is absent from the page after sending.

## Out of scope

- Showing a finding's triage history or notes: the audit log is the record (spec 060); a console
  view of the audit log is not planned in sprint 12.
- Triage of several findings at once.
- The status in the report's findings table beyond what spec 060 already shows.
