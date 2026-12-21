# Spec 050 — The traces and the incident timeline in the console

Sprint 10, story S10-2. Depends on: 049 (the import and the read routes `GET …/traces`,
`GET …/traces/{trace_id}`, `GET …/incident-timeline`), 046 (the read-only panel pattern: the
API's answer is shown, nothing derived, the panel follows the runs), 015 (the runs list an
engagement page already reads and polls). Packages: `web/src/`, `docs/`. No API change, no schema
change, no change to the import, the scope lock, the audit log or the ledger.

## Goal

Spec 049 answered with an API: imported traces, a trace's spans and an incident timeline that
lines the engagement's findings up with the imported model calls. When this spec is done the
console shows that answer on the engagement page: the traces of the engagement, a trace's spans
in time order, and the incident timeline with an optional time range, limit and trace filter.

The console adds nothing to the answer and decides nothing: order, fields, span statuses,
severities and `truncated` are the API's answer, and the console shows them as sent. What a trace
carried is a digest — there is no prompt or completion text in the API, and none in the console.

## User story

As an incident responder I imported the LLM gateway's trace export around an incident (spec 049).
On the engagement page I see the traces that were imported, open one to read its spans with
model, operation, status, duration and token counts, and read the incident timeline to line the
failing model calls up with the engagement's findings — without reading JSON.

## Interface

- **`api.listTraces(engagementId)`** returns `TraceSummary[]`, the answer of `GET …/traces` (the
  API's order: newest last span first). Each: `trace_id`, `spans`, `first_started_at`,
  `last_ended_at`, `models`, `error_spans`, `input_tokens`, `output_tokens` (`null` when no span
  of the trace has a token count).
- **`api.getTrace(engagementId, traceId)`** returns `Trace`, the answer of
  `GET …/traces/{trace_id}`: `trace_id`, `spans` in the API's order. `traceId` is encoded with
  `encodeURIComponent`, because a Langfuse trace id may hold a slash (`gateway/chat`, spec 049).
  Each `Span`: `span_id`, `parent_span_id`, `trace_id`, `name`, `operation`, `system`, `model`,
  `status` (`unset` | `ok` | `error`), `started_at`, `ended_at`, `duration_ms`, `input_tokens`,
  `output_tokens`, `content_sha256`, `import_id`.
- **`api.incidentTimeline(engagementId, options)`** returns `IncidentTimeline`, the answer of
  `GET …/incident-timeline`: `engagement_id`, `from`, `to`, `truncated`, `entries`. `options`:
  `from`, `to`, `traceId`, `limit`, each sent as its query parameter (`from`, `to`, `trace_id`,
  `limit`) only when given. Each entry: `kind` (`finding` | `span`), `at`, and the fields of its
  kind — a finding: `finding_id`, `run_id`, `rule_id`, `title`, `severity`, `status`; a span:
  `trace_id`, `span_id`, `name`, `operation`, `model`, `span_status`, `duration_ms`,
  `input_tokens`, `output_tokens`.
- **Panel `TracesPanel`** on the engagement page, after the guardrail panel. It is shown for
  every engagement (an engagement may have no traces yet); it has two blocks, **Traces** and
  **Incident timeline**. The panel is keyed on the engagement id: a navigation between two
  engagements (which keeps the page's instance, `app.tsx`) starts the panel afresh, so a trace
  filter or an opened trace of one engagement is never carried to another.

### Traces block

- Reads the trace list. With no trace: "No traces imported yet."
- Each trace (`data-testid="trace-row"`), in the API's order:
  - the trace id in full (monospace, wrapped), and `1 span` / `N spans`;
  - its time span: the first start and the last end, formatted like every time in the console
    (`formatTime`, the runs panel's local date/time string), separated by ` – `;
  - `models: <names joined by ", ">`, or `models: —` when the list is empty;
  - `N error span` / `N error spans` when `error_spans` is above 0 (left out at 0);
  - `tokens in X / out Y` (a null sum as `—`).
- A button `View spans` (label `Hide spans` while open) reads `api.getTrace` for that trace and
  shows its spans (`data-testid="span-row"`) in the API's order: status badge (the API's value),
  name, the started time, the duration, and the lines `operation · system · model` (each `—` when
  null), `tokens in X / out Y`, `parent <parent_span_id>` when it has a parent, and
  `content sha256:<first 12 hex>…` (the shortened digest, as for a corpus, spec 046). Only the
  opened trace's spans are read; a failed read says "Could not load the trace: <message>"
  (`role="alert"`) inside that trace's block. Opening another trace closes the first.
- A button `Timeline for this trace` sets the timeline's trace filter to that trace id.

### Incident timeline block

- Reads `api.incidentTimeline` with the controls' values:
  - `from` and `to`: text inputs (placeholders `from (RFC 3339)` and `to (RFC 3339)`), sent
    trimmed when not blank, as typed. The console validates no date: the API refuses a zoneless
    or reversed bound with 422 and the console shows its message.
  - `limit`: digits only (placeholder `limit (200)`), sent as a number when not blank; blank
    leaves the API's default.
  - While a trace filter is set (from the traces block) the header says `Trace <trace_id>` with a
    button `Show all entries`, and the line "Findings belong to no trace and are left out."
    appears (spec 049). A trace filter is sent as `traceId` and any change of the controls reads
    the timeline again with the new values.
- Each entry (`data-testid="timeline-entry"`), in the API's order — the console never re-sorts:
  - the time (`formatTime(at)`) and a kind badge `finding` or `span`;
  - a finding: the severity badge (the API's severity), `rule_id` (or `?`), ` — <title>` when it
    has one, its `status`, and `run <run_id>` on a second line;
  - a span: the span status badge (`span_status`), the name, the duration, the line
    `operation · model` (each `—` when null) followed by ` · tokens in X / out Y` when a token
    count is present, and the line `trace <trace_id> · span <span_id>`.
- `truncated: true`: a notice (`role="status"`) "Showing the first N entries; more match." (N is
  the entries returned).
- No entries: "No findings or spans in this range."
- A failed timeline request: "Could not load the incident timeline: <message>"
  (`role="alert"`), and the controls stay usable.
- **It follows the runs**, like the guardrail panel (spec 046 §5): the timeline reads the
  engagement's runs (`useRuns`, one query and poll for the page) and is read only after that
  answer has arrived — while it is pending the block shows `Loading…`, and when the runs request
  fails the block shows "Could not load the runs the incident timeline depends on: <message>"
  (`role="alert"`) and reads no timeline until a runs answer arrives. The timeline query is
  keyed on the engagement's final runs (each final run's id, sorted): a run that finishes makes a
  new key, so the timeline is read again and a finding of that run appears — also while an earlier
  read is still in flight, where a plain invalidation would hand back that same read. The traces
  list and a trace's spans do not wait for the runs answer.

## Behaviour

1. **The API's answer is shown as sent.** Entries and spans keep the API's order; `truncated`,
   `status`, `span_status`, `severity` and `kind` are the API's fields and are never derived,
   counted or re-ordered. A value the console does not know (a new status, a new kind's absence)
   is shown as it is (an unknown status gets the neutral badge).
2. **Formatting.** Times go through `formatTime`. Durations go through one helper
   (`formatMs`): under one second `<rounded> ms`, under one minute `<seconds with one decimal> s`,
   else `<m>m <s>s` from the rounded total seconds; a negative or non-finite duration is `—`.
   Token counts are `in X / out Y` with `—` for null. A count is singular for 1 (`1 span`,
   `1 error span`).
3. **Digests, never text.** `content_sha256` and `trace_id` are shortened only where this spec
   says so (the span's content digest to `sha256:` and 12 hex digits with `…`); a shortened
   digest that has no more digits is left as it is. No prompt or completion text exists in the
   API (spec 049), so none is shown.
4. **Untrusted text is text.** Trace ids, span ids and names, models, operations, systems,
   finding titles and API error messages come from imports or from runs; React renders them as
   text and they are never placed in `dangerouslySetInnerHTML` or a URL's script.
5. **Reads only, apart from the import form.** The traces block and the timeline block start no
   import and change nothing: no control that writes, and no request other than the read routes
   of spec 049 and the runs list. The import form of spec 052 sits in the traces block and is
   its own write control; the `View spans` and `Timeline for this trace` buttons only change
   what is read.
6. **Empty is said, not left blank.** No trace: "No traces imported yet."; no timeline entries:
   "No findings or spans in this range."; the read routes write and audit nothing (spec 049).
7. **Errors are shown where they happen.** A failed trace list, a failed trace read and a failed
   timeline are each shown with the API's message in their own block; a failed runs list is shown
   once in the timeline block and the timeline is read once a runs answer arrives.
8. **Nothing else changes.** The scope lock, the forwarder, the ledger, the report, the run
   lifecycle, the import and every other panel are untouched.

## Acceptance criteria

- [x] The traces block lists each trace in the API's order with its span count, first start,
      last end, models, error spans (left out at 0) and token sums (a null sum as `—`).
- [x] `View spans` reads that trace with its id URL-encoded and shows its spans in the API's
      order with status, name, duration, started time, operation/system/model, tokens, parent and
      the shortened content digest; `Hide spans` closes it; a failed read shows the API's message
      for that trace only.
- [x] The incident timeline shows findings and spans in the API's order with the kind-specific
      fields (severity, rule id, title, status, run id; span status, name, duration, operation,
      model, tokens, trace and span id).
- [x] `from`, `to` and `limit` are sent as typed when given (and left out when blank); a 422 from
      the API is shown with its message and the controls stay usable.
- [x] `Timeline for this trace` filters the timeline to that trace, shows the note about
      findings being left out and `Show all entries` clears the filter (the timeline is read
      again without `trace_id`).
- [x] `truncated: true` shows the notice with the number of entries returned; an empty timeline
      says so.
- [x] The timeline is read only after the runs list has arrived, the pending and failed runs list
      are said, and a run that turns final reads the timeline again.
- [x] Text from the API (a trace id, a span name, a finding title, an error) carrying markup is
      shown as text; the read blocks have no control that writes (the import form is spec 052).
- [x] A navigation to another engagement starts the panel afresh: its trace filter is not sent
      with the other engagement's timeline.
- [x] Unchanged: `pnpm lint`, `pnpm test`, `make lint` and `make test` (no API change).

## Test cases

Unit (`web/src/__tests__/traces.test.tsx`, synthetic traces and digests only):
`lists each trace in the API's order with its counts, models, error spans and token sums`,
`says so for an engagement without traces`,
`reads a trace's spans only when View spans is pressed, in the API's order`,
`says so when a trace read fails, and the other traces stay readable`,
`shows findings and spans of the timeline in the API's order with their kind's fields`,
`sends from, to and limit as typed, and shows the API's 422 with the controls still usable`,
`filters the timeline by trace, says findings are left out, and clears the filter`,
`shows the truncation notice with the entries returned, and says an empty timeline`,
`reads the timeline after the runs list, says a pending or failed runs list, and reads again when
a run is final`,
`says a failed runs list and reads the timeline once a runs answer arrives`,
`shows markup from the API as text and has no control that writes`,
`formats a duration and a token pair from the API's numbers`,
`keys the timeline on the final runs only`.
Unit (`web/src/__tests__/api.test.ts`): `listTraces, getTrace and incidentTimeline read the trace
routes`, and `getTrace URL-encodes a trace id holding a slash`.
Security: the markup test; the panel has no control that writes; the read routes are member-level
(spec 049).
Integration (`web/src/__tests__/engagement.test.tsx`, `web/src/__tests__/offline-launcher.test.tsx`):
the engagement page renders the traces panel and reads the traces list and the timeline, and
`resets the traces panel's trace filter when the engagement changes`.

## Out of scope

- The import form in the console (paste or choose an export, show the counts of
  `TraceImportOut`): spec 052; the import route is in the API (spec 049).
- A browser-safe lookup for a trace id that is only dots (`.` or `..`): the API's read route
  takes the id as a path parameter and a browser normalises a dot segment (even `%2E%2E`) out of
  the path, so such an id cannot be read from the console. A query-parameter read route is an API
  change (spec 049) and is recorded as a follow-up in `TASKS.md`.
- A chart over time; links from a timeline finding to the findings page; a span's full digest or
  import id.
- Sealing imported telemetry into the evidence ledger, a report section for traces, trace
  deletion or retention.
- Findings → detections and the full framework/Navigator exports (sprint 11).
