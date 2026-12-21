# Spec 052 — The trace import form in the console

Sprint 10, story S10-2 follow-up. Depends on: 049 (the import route and its `TraceImportOut`),
050 (the traces panel the form sits in), 002 (engagement members and their roles), 008 (the
session's CSRF token and the API client). Packages: `web/src/`, `docs/`. No API change, no schema
change, no change to the import itself, the scope lock, the audit log or the ledger.

## Goal

Spec 050 made the traces and the incident timeline readable in the console, while the import
route of spec 049 could only be reached with a hand-made POST. When this spec is done the
engagement page has an **import form**: an engagement owner or operator pastes an OpenTelemetry
GenAI (OTLP JSON) or Langfuse trace export — or chooses the JSON file — and the console hands
that export, unchanged, to `POST /api/engagements/{id}/traces/import`, shows the counts the API
answers (`TraceImportOut`: spans total, kept, stored, duplicate, skipped and traces) and shows
the API's refusals (413, 422, …) with their status and message. The console parses nothing: the
export is the request's body, and every verdict is the API's.

## User story

As an incident responder on an engagement, I paste the LLM gateway's trace export into the
engagement page (or pick the file it was saved to) and see what the import stored, instead of
building a request by hand.

## Interface

- **`api.importTraces(engagementId, body)`** sends `POST /api/engagements/{id}/traces/import`
  with the export itself as the request body (a string of pasted text or a chosen `File`),
  `Content-Type: application/json`, the session's CSRF header (`X-Khandaq-CSRF`, as every
  mutation) and `credentials: "same-origin"`. Resolves to `TraceImportOut`; a non-2xx response
  throws `ApiError` with the API's status and `detail` message, as every other call.
  `TraceImportOut`: `import_id`, `source`, `payload_sha256`, `payload_bytes`, `spans_total`,
  `spans_kept`, `spans_stored`, `spans_duplicate`, `spans_skipped`, `traces`, `imported_at`.
- **`api.listMembers(engagementId)`** returns the `GET /api/engagements/{id}/members` answer:
  `Member[]` with `user_id`, `role`, `email`.
- **`mayImport(me, members)`** — a pure helper exported from the component module: whether the
  signed-in user may import, mirroring the API's effective role (`deps.effective_role`): an
  `org_role` of `admin` is `true`; `read_only` is `false`; otherwise the member row with
  `user_id === me.id` must have role `owner` or `operator`. No row or no members answer is
  `false`.
- **`TraceImportForm`** inside the Traces block of `TracesPanel`, above the trace list; the panel
  now also receives the engagement's `state` from the engagement page.
  - The form is shown when `mayImport` holds and the engagement's state is not `closed`.
  - A textarea (`aria-label="trace export"`, placeholder "Paste an OpenTelemetry GenAI (OTLP
    JSON) or Langfuse export"), a file input (`aria-label="trace export file"`,
    `accept=".json,application/json"`), the line "Paste an export or choose a JSON file. No
    prompt or completion text is stored." and a button `Import traces` (`Importing…` while the
    request is in flight).
  - Choosing a file clears the pasted text; typing in the textarea clears the chosen file. The
    button is disabled while pending and when neither a file nor non-blank text is given.
  - On submit the body is the chosen `File` or the pasted text exactly as typed (the console
    neither parses nor trims it), handed to `api.importTraces`.
  - Success (`201`): a `role="status"` line (`data-testid="trace-import-result"`) with the API's
    answer: `Imported <import_id> (<source>): <spans_total> spans total, <spans_kept> kept,
    <spans_stored> stored, <spans_duplicate> duplicate, <spans_skipped> skipped, <traces>
    traces.` The paste and the chosen file are cleared, and the traces list, an expanded
    trace's spans and the incident timeline are read again: a read of those keys still in
    flight is cancelled first (it carries pre-import data), then `["traces", engagementId]`,
    `["trace", engagementId]` and `["timeline", engagementId]` are invalidated.
  - Failure: `role="alert"` — `Import refused (<status>): <message>` for an `ApiError`,
    `Import failed: <message>` otherwise. The paste or chosen file stays so it can be sent
    again; a change to the input clears the previous error and result.
  - A user who may not import reads "Importing traces needs the engagement owner or operator
    role." When the role cannot be established (the `me` or members read is pending or failed)
    neither the form nor a message is shown. A closed engagement shows "A closed engagement
    takes no traces." instead of the form.

## Behaviour

1. **The API decides everything.** The console never parses the export, never decides whether it
   is OTLP or Langfuse, never counts spans, and shows every number and every message the API
   answered: the counts are the `TraceImportOut` fields as sent, the source is the API's.
2. **The export is the body.** `api.importTraces` sends the text (or the file's bytes) as the
   request body with `Content-Type: application/json` — not wrapped in a JSON field — and sends
   the CSRF header like every other mutation (spec 008). No `Authorization` header is added.
3. **Only an owner or operator imports.** The form is gated by `mayImport` (an org admin, or a
   member with role `owner` or `operator`; an org `read_only` user never); the API enforces the
   same rule (spec 049), so a role lost meanwhile surfaces as the API's 403 message.
4. **Nothing is kept in the page.** The export text is sent and then cleared; no export body,
   prompt or completion text is logged, stored or rendered anywhere else. After a success the
   form is empty and the counts stay until the next input change or submit.
5. **The list catches up.** A successful import cancels a pending read of `["traces",
   engagementId]`, `["trace", engagementId]` and `["timeline", engagementId]` (a read in flight
   carries pre-import data, and an invalidation alone reuses it while it has no data yet), then
   invalidates all three: the trace list shows the new traces, an expanded trace reads its spans
   again, and the timeline is read again (spec 050's key on the final runs is unchanged).
   Nothing is inserted or re-sorted by the console.
6. **Untrusted text is text.** API error messages, `import_id` and source names are rendered as
   React text, never markup.
7. **Nothing else changes.** The read blocks of spec 050, the scope lock, the egress forwarder,
   the ledger, the report, the run lifecycle and every other panel are untouched; the import
   route is the unchanged API of spec 049.

## Acceptance criteria

- [x] Only an effective owner or operator sees the form; an org admin does; a viewer, an org
      `read_only` user and a plain member do not (and read the role sentence); while the role is
      unknown (an unanswered or failed `me` or members read) no form and no message is shown.
- [x] A pasted export is sent as the request body, unchanged, to the import route with
      `Content-Type: application/json` and the CSRF header, and the counts of `TraceImportOut`
      are shown as the API sent them.
- [x] A chosen JSON file is sent as the body; choosing it clears the paste and typing clears the
      file; the button is disabled while pending or without input.
- [x] A 413 and a 422 refusal are shown with the API's status and message; the input stays for a
      retry; a change of input clears the previous answer; a message carrying markup is text.
- [x] A successful import clears the form and reads the traces list, an expanded trace's spans
      and the timeline again; a pending read of those keys is cancelled so the refetch is a new
      read, and a late pre-import answer does not replace it.
- [x] A closed engagement shows "A closed engagement takes no traces." instead of the form.
- [x] `pnpm lint` and `pnpm test` are green; `make lint` and `make test` are unchanged (no API
      change).

## Test cases

Unit / component (`web/src/__tests__/traces.test.tsx`):
`shows the import form only to an owner or operator, and says so to the others`,
`shows no form while the role cannot be established`,
`imports a pasted export and shows the counts the API returned, then reads the traces and the timeline again`,
`refreshes an expanded trace and replaces a pending trace list read after a successful import`,
`cancels a pending traces read so the refetch after an import is a new read`,
`imports a chosen file, and choosing a file clears the paste while typing clears the file`,
`shows a 413 and a 422 refusal with the API's message and keeps the input`,
`says a closed engagement takes no traces instead of the form`.
Unit (`web/src/__tests__/api.test.ts`): `importTraces sends the export itself with the CSRF token`,
`importTraces reports the API's refusal`, `listMembers reads the engagement's members`.
Security: the role gate cases; the CSRF header on the POST; the markup message shown as text.
Integration (`web/src/__tests__/engagement.test.tsx`,
`web/src/__tests__/offline-launcher.test.tsx`): the engagement page renders the traces panel of
spec 050 with the engagement's state unchanged.

## Out of scope

- A browser-safe lookup for a trace id that is only dots: its own follow-up in `TASKS.md` (an
  API route change in spec 049).
- A history of past imports, deleting an import or a span, a drag-and-drop zone, a URL import and
  client-side JSON or size validation (the API refuses with 413 / 422 and the console shows it).
- Sealing imported telemetry into the ledger or the report, a chart over time.
- Findings → detections and the full framework/Navigator exports (sprint 11).
