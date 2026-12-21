# Spec 049 — OTel GenAI traces imported, and the incident timeline

Sprint 10, story S10-1. Depends on: 002 (engagement, roles, audit log), 045 (the digest-not-text
rule of the guardrail harness). Packages: `api/src/khandaq/traces.py`,
`api/src/khandaq/routers/traces.py`, `api/src/khandaq/models.py`, `api/src/khandaq/schemas.py`,
`api/src/khandaq/main.py`, one migration, `api/tests/`, `docs/`. No change to the scope lock, the
audit log, the evidence ledger, the run lifecycle, the report or the console.

## Goal

The runtime telemetry of the system under test is where an incident is reconstructed from. When
this spec is done an engagement can take an **OpenTelemetry GenAI trace export** (OTLP JSON) or a
**Langfuse trace export** and shows an **incident timeline**: the engagement's canonical findings
and the imported model calls in time order, with the model, the operation, the status, the
duration and the token counts of each call. The prompts and completions of the traces are never
stored: a span keeps its identifiers, its timing, the documented `gen_ai.*` scalars and a digest
of what it carried.

## User story

As an incident responder on an engagement, I paste the trace export my LLM gateway wrote around
the time of an incident and get one timeline that lines the failing model calls up with the
findings of the engagement, so that I can reconstruct what happened without copying prompt text
into Khandaq.

## Interface

- **Table `trace_imports`** (migration `0017_incident_traces`): one row per accepted import.
  - `id` (Text PK, `imp_…`), `engagement_id` (FK `engagements.id`, not null), `source`
    (`otel-genai` | `langfuse`), `payload_sha256` (`sha256:` + hex of the request body as
    received), `payload_bytes` (> 0), `spans_total`, `spans_kept`, `spans_stored`,
    `spans_duplicate`, `spans_skipped` (integers, not null), `traces` (distinct trace ids among the
    kept spans of this import), `imported_by` (FK `users.id`), `created_at`.
  - Checks: `source in ('otel-genai','langfuse')`, `payload_bytes > 0`,
    `spans_stored + spans_duplicate = spans_kept` and `spans_kept + spans_skipped = spans_total`,
    all counts `>= 0`. Index `ix_trace_imports_engagement_created (engagement_id, created_at)`.
- **Table `incident_spans`**: one row per kept span of an import.
  - `id` (Text PK, `isp_…`), `engagement_id` (FK `engagements.id`), `import_id` (FK
    `trace_imports.id`), `trace_id`, `span_id`, `parent_span_id` (nullable), `name`, `operation`
    (nullable), `system` (nullable), `model` (nullable), `status` (`unset` | `ok` | `error`),
    `started_at`, `ended_at` (timestamptz), `input_tokens`, `output_tokens` (nullable integers),
    `content_sha256` (`sha256:` + hex), `created_at`.
  - Constraints: unique `uq_incident_spans_trace_span (engagement_id, trace_id, span_id)`,
    `ck_incident_spans_status`, `ck_incident_spans_time_order (ended_at >= started_at)`,
    `ck_incident_spans_tokens` (`input_tokens >= 0`, `output_tokens >= 0`); index
    `ix_incident_spans_engagement_started (engagement_id, started_at)`.
- **`POST /api/engagements/{engagement_id}/traces/import`** — role `owner` or `operator`.
  The body is the export itself, as JSON. It is refused with **413** above `MAX_IMPORT_BYTES`
  (2,000,000 bytes) and with **422** when it is not JSON or not one of the two exports. The
  source is read from the body: an object with a list `resourceSpans` is an OTLP export
  (`otel-genai`); an object with a list `observations` (one trace) or a list `traces` (several)
  is a Langfuse export (`langfuse`); anything else is "not an OTLP JSON or Langfuse trace export".
  A closed engagement is **409** before the body is read (behaviour 8). A body that has not
  arrived within 600 s is **408**, and an import beyond `KHANDAQ_TRACE_MAX_IMPORTS` (default
  `2`) in flight in this API process at once is **429** with `Retry-After: 30` (behaviour 9).
  - `201` with `TraceImportOut`:
    ```json
    {"import_id": "imp_…", "source": "otel-genai", "payload_sha256": "sha256:…",
     "payload_bytes": 1234, "spans_total": 9, "spans_kept": 4, "spans_stored": 3,
     "spans_duplicate": 1, "spans_skipped": 5, "traces": 2,
     "imported_at": "2026-12-19T10:00:00Z"}
    ```
  - An accepted import writes **one audit entry** `traces.imported` with
    `{import_id, source, payload_sha256, spans_total, spans_kept, spans_stored,
    spans_duplicate, spans_skipped, traces}` — no span text, no attribute values.
- **`GET /api/engagements/{engagement_id}/traces`** — any member. The traces of the engagement,
  newest `last_ended_at` first: `TraceSummaryOut` per trace:
  `{trace_id, spans, first_started_at, last_ended_at, models (sorted distinct non-null),
  error_spans, input_tokens, output_tokens}` (the two token sums are `null` when no span of the
  trace has a token count). `limit` (integer, 1..500, default 200) returns the first `limit`
  traces of that order; an out-of-range or non-integer value is **422**.
- **`GET /api/engagements/{engagement_id}/traces/{trace_id}`** — any member. `trace_id` is a path
  parameter, so a Langfuse id holding a slash (`gateway/chat`) is read through its URL-encoded
  form rather than cut at the slash. A 32-hex `trace_id` is read case-insensitively (OTel stores
  it lowercased, so an id pasted uppercase from an export finds the trace; a Langfuse id that
  happens to be 32 hex is stored as exported and found in either case) and the answer carries the
  stored `trace_id`; any other id, e.g. a Langfuse id, is compared as given. A `trace_id` holding
  a NUL is **404** (no stored id can
  hold one, and PostgreSQL refuses the query). `TraceOut` `{trace_id, spans: [SpanOut]}` ordered by
  `started_at`, `span_id`; **404** when the engagement has no span of that trace. `SpanOut`:
  `{span_id, parent_span_id, trace_id, name, operation, system, model, status, started_at,
  ended_at, duration_ms, input_tokens, output_tokens, content_sha256, import_id}` with
  `duration_ms = (ended_at - started_at)` in milliseconds, rounded to three decimals.
- **`GET /api/engagements/{engagement_id}/trace?trace_id=…`** — any member. The same trace as the
  path route, named in the query string instead of the path (follow-up of spec 049, from
  CodeRabbit on #121): a browser normalises a dot segment out of a path (`..`, `.`, their
  `%2E` forms too), so a Langfuse trace id that is only dots cannot reach the path route. The
  query carries every id as given; a slash id reads here too. The lookup is the path route's
  (scoped to the engagement, 32-hex in either case, answer with the stored id, **404** when the
  engagement has none of it), a `trace_id` holding a NUL is **404**, an absent `trace_id` or a
  blank one (empty or whitespace-only) is **422**. The path route stays as documented above.
- **`GET /api/engagements/{engagement_id}/incident-timeline`** — any member. Query parameters:
  `from`, `to` (RFC 3339, inclusive, optional; `from` after `to`, a zoneless bound or one whose
  zone conversion leaves the date range is 422), `trace_id` (optional; non-blank, a NUL in it is
  422),
  `limit` (1..500, default 200). `TimelineOut`:
  ```json
  {"engagement_id": "eng_…", "from": "…", "to": "…", "truncated": false,
   "entries": [ … ]}
  ```
  Entries are ordered by `at` ascending, a `finding` before a `span` at the same instant, then by
  the finding's id (a span: span id, then trace id). Each source is read in that order up to
  `limit + 1` rows, enough for the first `limit` of the merge and the `truncated` flag.
  - `kind: "span"`: `{at: started_at, trace_id, span_id, name, operation, model,
    span_status, duration_ms, input_tokens, output_tokens}`.
  - `kind: "finding"` (canonical findings only): `{at, finding_id, run_id, rule_id, title,
    severity, status}` where `at` is the finding's run's `ended_at`, else its `started_at`, else
    the finding's `created_at`.
  - `trace_id` narrows the timeline to that trace's spans (findings belong to no trace and are
    left out). `truncated` is true when more entries match than `limit` returns.

## Behaviour and rules

1. **Two sources, one shape.** OTLP: every span is found under
   `resourceSpans[*].scopeSpans[*].spans[*]`; a span is **kept** when at least one of its
   `attributes` keys starts with `gen_ai.` and it has `traceId` (32 hex, lowercased), `spanId`
   (16 hex), `parentSpanId` (16 hex when present), a non-blank `name`, `startTimeUnixNano` and
   `endTimeUnixNano` (positive, `end >= start`). Any other span is counted in `spans_skipped`.
   Langfuse: every trace (one trace object whose `observations` is a list, else each object of
   the `traces` list; `observations: null` beside a `traces` list is a traces list) yields its
   `GENERATION` observations as kept spans; every other observation type is skipped. A
   collection field that is present must be a list (`scopeSpans`, `spans`, `observations`, a
   malformed one is 422, not an empty list).
2. **Fail closed.** A kept span that is malformed — a bad id, a missing or inverted timestamp, a
   non-integer (or boolean/float) token count or one above the 32-bit storage range, a
   non-integer or out-of-range `status.code`, an over-long string (name > 300, system or
   operation > 100, model > 200, trace or span id > 128 chars), a text holding a NUL or a lone
   surrogate, a time without a zone or one whose UTC conversion leaves the date range (a kept
   time must lie inside years 2..9998 UTC, so it stays inside years 1..9999 in any session time
   zone) —
   refuses the whole import with **422** naming the span; nothing is stored, nothing is audited.
   So does a body that is not JSON (NaN and Infinity included).
3. **Only the documented scalars are extracted, never text.** From OTel attributes only
   `gen_ai.system` (else `gen_ai.provider.name`), `gen_ai.operation.name`,
   `gen_ai.request.model` (else `gen_ai.response.model`), `gen_ai.usage.input_tokens` (else
   `gen_ai.usage.prompt_tokens`) and `gen_ai.usage.output_tokens` (else
   `gen_ai.usage.completion_tokens`) are read. Prompt, completion, message and tool attributes
   are never read into a column, a response or an audit detail. `content_sha256` is
   `sha256:` + hex of the compact, key-sorted, ASCII-escaped JSON (`ensure_ascii`) of the span's
   `attributes` list as given (OTel), or of `{"input": …, "output": …}` as given (Langfuse).
   status: OTel `status.code` 1 → `ok`, 2 → `error`, else `unset`; Langfuse `level` `ERROR` →
   `error`, else `ok`. Langfuse keeps `operation = "generation"`, `system = null`; tokens from
   `usage.input` / `usage.output`. A Langfuse observation that names a `traceId` other than its
   trace's `id` is refused (422).
4. **One span once.** The unique `(engagement_id, trace_id, span_id)` makes a re-import
   idempotent: the insert is conflict-aware (`ON CONFLICT DO NOTHING`), so a span already stored
   for the engagement — even by a concurrent import — is counted in `spans_duplicate` and its
   stored row is unchanged (first import wins). `spans_stored + spans_duplicate = spans_kept`.
   An import is inserted in chunks of at most 1,000 spans per statement — a row binds 16
   parameters and PostgreSQL allows 65,535 per statement — in the same transaction, so an
   export under the 2,000,000-byte limit with more than 4,095 kept spans is still one `201`.
5. **Tenancy.** Every query is scoped to the engagement of the path; a trace of another
   engagement is 404 on the trace route and absent everywhere else. Reading is for any member;
   importing needs `owner` or `operator` (403 otherwise). No route edits or deletes a span.
6. **Audited once.** An accepted import records `traces.imported`; a refused one records nothing
   (the caller had the role; the refusal is the answer). Reads write and audit nothing.
7. **Nothing else changes.** The scope lock, the egress forwarder, the evidence ledger, the
   report, the run lifecycle and the console are untouched. Imported telemetry is engagement
   metadata, not evidence: nothing is sealed into the ledger and no report pin covers it.
8. **A closed engagement takes no import.** `closed` is read-only
   (`docs/architecture/04-engagement-scope-and-authz.md`): `POST …/traces/import` into a closed
   engagement is **409** before the body is read, and nothing is stored or audited. The importer's
   role and the engagement's state are read again, under the lock that closing takes, before
   anything is stored: a close that lands while the body is arriving still refuses the import
   (409) and a role lost meanwhile is 403 — in both cases nothing is stored or audited. The read
   routes stay open on a closed engagement.
9. **A slow or crowded import takes no more than its share.** The request's connection is given
   back before the body is read, so a trickled body holds no pooled database connection. A body
   that has not arrived within 600 s is **408**. At most `KHANDAQ_TRACE_MAX_IMPORTS` (default
   `2`, minimum `1`) imports are held in memory at once in one API process; one more is **429**
   with `Retry-After: 30` before its body is read. A slot is kept until the import is stored or
   refused, and given back on every way out.
10. **A NUL or a blank trace filter is never a 500.** A `trace_id` holding a NUL is refused
    before any query (404 on both trace routes, 422 on the timeline); an empty or whitespace-only
    `trace_id` on the timeline or the query trace route is 422 rather than a filter that silently
    leaves the findings out; an absent `trace_id` on the query trace route is 422.
11. **The API session is pinned to UTC.** Every API connection runs with `timezone=UTC`, so a
    `timestamptz` value is read in UTC whatever the database or role default is. An `options`
    value in `KHANDAQ_DATABASE_URL` is kept; the time zone flag is appended to it.
12. **A trace list is bounded.** `GET …/traces` takes `limit` (1..500, default 200); an
    out-of-range or non-integer value is **422**. The first `limit` traces of the documented order
    (newest `last_ended_at` first, tied `trace_id` descending) are returned, and the response keeps
    its shape (a list of `TraceSummaryOut`): a caller reads no truncation flag. The grouping stays
    in the database — no span row is loaded to count it — and only the first `limit` summaries are
    kept after the sort.

## Acceptance criteria

- [x] An OTLP GenAI export imports (`201`): the `gen_ai.*` spans are stored, the other spans are
      `spans_skipped`, the counts add up and the documented fields are set (system, operation,
      model, status, timestamps, token counts, `content_sha256`).
- [x] A Langfuse export (one trace and a list of `traces`) imports: `GENERATION` observations are
      stored with model, tokens, status and digest; other observation types are skipped.
- [x] Re-importing the same export stores nothing new: every kept span is `spans_duplicate` and
      the stored rows are unchanged (`import_id` of the first import kept).
- [x] A malformed kept span (bad id, inverted time, non-integer tokens, bad status code, an
      over-long name) and a body above the limit are refused (422 / 413) and leave no
      `trace_imports`, `incident_spans` or `traces.imported` behind.
- [x] No prompt or completion text of the export appears in any stored row (`incident_spans`,
      `trace_imports`), in the import response or in the audit entry; `content_sha256` matches
      the documented digest.
- [x] `GET …/traces` lists each trace with its span count, first/last time, models, error spans
      and token sums, newest first; `GET …/traces/{trace_id}` returns one trace's spans in time
      order and 404s for a trace of another engagement.
- [x] `GET …/trace?trace_id=…` returns the same trace for every id — a dot-only id (`.`, `..`), a
      slash id and a 32-hex id in either case — 404s across engagements, is 404 on a NUL and 422
      on an absent or blank `trace_id`; a viewer reads it, a stranger gets 403; the console's
      `api.getTrace` reads through this route.
- [x] `GET …/traces` takes `limit` (1..500, default 200): the first `limit` traces in the
      documented order are returned, and an out-of-range or non-integer value is 422.
- [x] `GET …/incident-timeline` merges canonical findings and spans by time (finding before span
      at the same instant) with the documented fields; `from`/`to` filter inclusively, a reversed
      range is 422, `trace_id` narrows to that trace's spans, `limit` truncates and sets
      `truncated`.
- [x] A closed engagement refuses an import (409) and stores and audits nothing; a close or a lost
      role that lands while the body arrives still refuses it (409 / 403) and stores nothing. The
      import gives its connection back while the body arrives, a body that does not arrive in 600 s
      is 408, and an import beyond `KHANDAQ_TRACE_MAX_IMPORTS` is 429 with `Retry-After: 30`.
- [x] A NUL in `trace_id` is 404 on the trace route and 422 on the timeline, and a blank
      `trace_id` filter is 422.
- [x] A `viewer` reads every route and cannot import (403); a stranger gets 403; an accepted
      import writes exactly one `traces.imported` audit entry with the counts and no text.
- [x] The schema constraints reject a bad source, a count mismatch and a duplicate
      `(engagement_id, trace_id, span_id)`; downgrading past 0017 refuses while an import record
      or an imported span exists. The schema revision test moves to `0017_incident_traces`.
- [x] Unchanged: scope lock, audit log, ledger and pin; `make lint` and `make test`.

## Test cases

Unit / integration (`api/tests/test_traces.py`, Postgres; synthetic traces only):
`test_an_otel_export_is_imported_with_its_genai_spans`,
`test_an_otel_export_skips_the_spans_without_genai_attributes`,
`test_a_langfuse_trace_is_imported_from_its_generations`,
`test_a_langfuse_export_of_several_traces_is_imported`,
`test_reimporting_an_export_stores_no_span_twice`,
`test_an_import_of_more_than_4095_spans_is_stored_in_chunks`,
`test_a_malformed_genai_span_refuses_the_whole_import`,
`test_an_export_that_is_neither_otel_nor_langfuse_is_refused`,
`test_an_import_above_the_size_limit_is_refused`,
`test_no_prompt_text_is_stored_returned_or_audited`,
`test_the_traces_route_lists_traces_newest_first`,
`test_the_traces_route_takes_a_limit_and_refuses_an_out_of_range_one`,
`test_one_trace_is_read_in_time_order_and_not_across_engagements`,
`test_the_incident_timeline_merges_findings_and_spans_by_time`,
`test_the_timeline_filters_by_time_and_trace_and_truncates`,
`test_a_viewer_reads_and_cannot_import`,
`test_an_accepted_import_writes_one_audit_entry`,
`test_a_malformed_langfuse_observation_is_refused`,
`test_a_langfuse_trace_id_with_a_slash_is_readable`,
`test_a_trace_is_read_by_query_parameter_for_any_id`,
`test_the_trace_query_route_refuses_an_absent_blank_or_nul_id_and_writes_nothing`,
`test_tied_spans_of_two_traces_sort_by_span_then_trace_id`,
`test_a_closed_engagement_takes_no_import`,
`test_a_close_that_lands_while_the_body_arrives_stops_the_import`,
`test_an_importer_who_lost_the_role_while_importing_stores_nothing`,
`test_the_import_holds_no_connection_while_the_body_arrives`,
`test_one_import_more_than_the_process_holds_is_refused_before_its_body_is_read`,
`test_a_body_that_never_arrives_is_refused_with_408`,
`test_a_trace_id_of_nul_or_blank_is_refused_and_never_a_500`.

Settings (`api/tests/test_settings.py`): `test_the_trace_import_cap_has_a_default_and_a_floor`.

Migration (`api/tests/test_migrations.py`):
`test_0017_creates_the_trace_tables_an_upgraded_install_lacks`.
Schema (`api/tests/test_schema.py`): the revision moves to `0017_incident_traces`.

## Out of scope

- A console view of the traces and the timeline (the API routes are the surface).
- Direct ingestion from a Langfuse or OTLP endpoint (the export is posted); OTLP logs and
  metrics; trace deletion or retention rules.
- Findings → detections and the full framework/Navigator exports (sprint 11).
- Sealing imported telemetry into the evidence ledger or the report pin.
