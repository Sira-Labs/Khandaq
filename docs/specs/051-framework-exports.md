# Spec 051 — Framework-filtered reports and the framework coverage export

Sprint 11, story S11-1. Depends on: 011 (the report, its pin and its audit), 020 (the mapping
tables and the Navigator layer), 021 (the deployment overlay), 043/047 (sections a report
carries). Packages: `api/src/khandaq/reports.py`, `api/src/khandaq/routers/reports.py`,
`api/tests/`, `docs/`. No change to the scope lock, the audit log's shape, the evidence ledger,
the run lifecycle, the core or the console.

## Goal

A client's questionnaire names one framework ("show me OWASP LLM 2026"). When this spec is done an
engagement member can export the report **for one framework** — `GET …/report?framework=…` and
`GET …/report.html?framework=…` carry only the findings mapped into it — and can read and download
the **framework coverage** of the engagement: every framework the mapping table in effect names,
with its version and source, and every entry the engagement's findings reference, plus the findings
that map to nothing. The same coverage is a section of the report and a CSV file.

## User story

As an assessor answering a client questionnaire, I export the engagement's report for one
framework and attach the framework coverage export, so that the client gets the findings, counts
and table versions of their framework without the rest of the engagement mixed in.

## Interface

- **`framework` query parameter on `GET /api/engagements/{engagement_id}/report` and
  `GET /api/engagements/{engagement_id}/report.html`** — any member. Optional; without it the
  report is what it was, plus the two sections below.
  - The value is trimmed and matched **case-insensitively** against the framework names known to
    the engagement: the frameworks of the mapping table in effect (`mapping_tables.versions`) and
    every framework recorded on one of the engagement's canonical findings
    (`x-khandaq.mappings[].framework` and `x-khandaq.mapping_table.versions`, for findings mapped
    under an overlay that is no longer in effect). `unmapped` is the core's marker, not a
    framework: **422**.
  - A blank or whitespace-only value, a value holding a NUL, or a name none of the above knows is
    **422**, and the message names the known frameworks (`unknown framework 'x'; known: atlas,
    nist-ai-rmf, …`). Never a 500.
  - With a filter the report describes **only the canonical findings that have at least one
    mapping into that framework**:
    - `findings`, `summary.total`, `summary.by_severity`, `summary.by_framework`,
      `mapping_tables`, `frameworks` and `unmapped` are over those findings. `summary.by_framework`
      keeps only entries of that framework (`<framework>:<entry id>` keys, as today).
    - a finding keeps all its mappings in its `mappings` list (a finding is listed whole).
    - `engagement`, `generated_at`, `evidence` (pin, count, verify), `scanner_consensus` and
      `guardrail` are unchanged: they describe the engagement, not a framework.
    - new top-level `"filter": {"framework": "<spelling>", "version": "<version>|null"}` — present
      only when a filter is set. `<spelling>` is the spelling the table in effect uses for the
      framework, else the one recorded on the findings.
  - Both exports are audited as before (`report.exported`, with the ledger pin they issue); the
    audit detail gains `"framework": "<spelling>"` when a filter was given.
- **The report JSON gains two top-level keys**, `frameworks` and `unmapped` (spec 051):
  ```json
  "frameworks": [
    {"framework": "atlas", "version": "v2026.09", "source": "https://atlas.mitre.org/techniques/",
     "findings": 2, "entries": [{"id": "AML.T0051", "findings": 1}, {"id": "AML.T0057", "findings": 1}]},
    {"framework": "owasp-agentic", "version": "2026", "source": "https://…", "findings": 0, "entries": []}
  ],
  "unmapped": {"findings": 1, "entries": [{"id": "acme.custom", "findings": 1}]}
  ```
  - `frameworks` lists every framework the mapping table in effect names — even one no finding
    touches (it is the full framework, not only what the findings happened to name) — and any
    framework a finding of the report references that the table no longer names. Sorted by
    framework name (lower-cased, then as spelled). With a filter, only the filtered framework.
  - `version` and `source` come from the table in effect: keys are matched trimmed and
    case-insensitively, and when the table names a framework in more than one spelling the
    smallest raw key decides its spelling, version and source. For a framework only recorded on
    findings the `version` is the latest recorded value (greatest in string order) and `source`
    is `null`. When a filter is set, the spelling and version of the filtered framework come
    from the engagement's canonical findings before filtering, so a framework only a
    filtered-out finding records keeps its name and version.
  - `entries` lists each entry id the report's findings map into that framework: the id trimmed,
    compared exactly (an overlay writing `aml.t0051` is a different entry from `AML.T0051`),
    sorted by id, with the number of findings naming it (a finding that names the same entry
    twice counts once).
  - `findings` is the number of the report's findings with at least one mapping into that
    framework (a finding counts once per framework, however many entries of it it names).
  - `unmapped` lists the findings whose only mapping is the core's `unmapped` marker (or that
    carry no mapping at all): their count and one entry per rule id, sorted.
- **`GET /api/engagements/{engagement_id}/report/frameworks`** — any member. Returns the coverage
  document on its own:
  ```json
  {"engagement_id": "eng_…", "generated_at": "2026-12-20T…Z",
   "frameworks": [ … as in the report … ], "unmapped": { … }}
  ```
  It issues no pin and writes nothing: like `GET …/report/navigator` it is a read and is not
  audited. A stranger gets 403 from the access dependency, a closed engagement still reads it.
- **`GET /api/engagements/{engagement_id}/report/frameworks.csv`** — any member. The same coverage
  as CSV: `text/csv; charset=utf-8`, `Content-Disposition: attachment;
  filename="khandaq-frameworks-<engagement id>.csv"`, `X-Content-Type-Options: nosniff`, header
  `framework,version,entry,findings`, one row per entry of every framework that has entries
  (frameworks in the order above, entries by id), then one row per unmapped entry with framework
  `unmapped`, an empty version and the rule id as entry. Quoting by the `csv` module (RFC 4180),
  `\n` line endings. A text cell that begins with `=`, `+`, `-`, `@`, a tab or a carriage return
  is written with a leading apostrophe, so a spreadsheet does not take an entry id from the
  mapping table or an adapter for a formula. Not audited, as above.
- **HTML**: a filtered report names its filter in the header line (`Framework: <name> (<version>)`,
  escaped); a new **Framework coverage** section (after the mapping-tables paragraph, before the
  findings table) lists each framework with its version and source and a table of its entries and
  counts, or says no finding references it; the unmapped findings are named by rule id. Every
  framework name, entry id, version and source is escaped (the mapping table can come from a
  deployment overlay).

## Behaviour and rules

1. **Canonical findings only, one snapshot.** Every count is over the engagement's canonical
   findings (dedup, as the report always has), read with the existing `_snapshot`
   (REPEATABLE READ) so coverage, summary and finding list cannot disagree when a run finishes
   during the export.
2. **Filter and coverage agree.** A finding of a framework-filtered report has a mapping into
   that framework; every finding counted in a coverage entry is in the report's findings; the sum
   of a framework's `findings` is never smaller than its largest entry count.
3. **Spelling, case and whitespace.** Framework names are trimmed and compared case-insensitively;
   the spelling returned is the table in effect's when it names the framework, else the spelling
   the findings record on their mapping table, else the one their mappings use (the smallest of
   each group, so the answer is deterministic). Entry ids are trimmed and compared exactly.
4. **Refusals are 422 and name what is accepted.** Blank, NUL, `unmapped`, unknown — every one
   names the frameworks the engagement knows. Validation happens before any export is recorded,
   so a refused export writes no `report.exported` entry.
5. **The pin is untouched.** `evidence.root`, `count`, `verify` and `POST …/report/verify` mean
   what they meant; `record_export` keeps writing `{format, root, count}` and adds `framework`
   only when one was given. `_was_issued` still matches on root and count.
6. **No new state.** No table, no migration, no column, no settings key. Nothing is stored per
   export beyond the audit entry that exists.
7. **Nothing else changes.** The scope lock, the audit log, the evidence ledger, the run
   lifecycle, the report's other sections and the console are untouched; the ATLAS Navigator
   layer (`GET …/report/navigator`) is unchanged.

## Acceptance criteria

- [x] The report JSON and HTML carry `frameworks` (every framework of the table in effect, with
      version, source, entry counts and finding count; a framework with no finding listed with
      `entries: []` and `findings: 0`) and `unmapped` (findings mapped to nothing, by rule id).
- [x] `?framework=owasp-llm-2026` narrows `findings`, `summary.total`, `summary.by_severity`,
      `summary.by_framework`, `mapping_tables`, `frameworks` and `unmapped` to findings with a
      mapping into that framework; the finding keeps all its mappings; `filter` names the
      framework and its version; the HTML names the filter and the same findings.
- [x] Framework names match case-insensitively and are trimmed; a framework recorded only on
      findings (an overlay no longer in effect) is listed with its recorded version and
      `source: null` and can be filtered on; entry ids are compared exactly and a duplicate
      mapping inside one finding counts once.
- [x] An unknown, blank, whitespace-only, NUL-holding or `unmapped` framework filter is 422 and
      names the known frameworks; nothing is audited for a refused export.
- [x] `GET …/report/frameworks` returns the coverage document with the report's numbers;
      `GET …/report/frameworks.csv` returns the header, the entry rows and the unmapped rows with
      the documented content type and file name.
- [x] A filtered export's `report.exported` audit entry carries `framework`; an unfiltered one
      does not; the pin and `report/verify` are unchanged.
- [x] A viewer and an analyst read the coverage and the filtered report; a stranger gets 403; a
      closed engagement still exports (read-only).
- [x] Unchanged: scope lock, audit log, ledger, run lifecycle; `make lint` and `make test`.

## Test cases

Integration (`api/tests/test_frameworks.py`, Postgres): `test_the_report_carries_the_coverage_of_every_framework`,
`test_a_framework_filter_narrows_the_report_to_that_framework`,
`test_the_filter_matches_case_insensitively_and_is_trimmed`,
`test_an_unknown_blank_nul_or_unmapped_framework_is_refused_and_never_a_500` (five values),
`test_a_framework_recorded_on_findings_only_is_listed_and_filterable`,
`test_a_filter_on_a_framework_only_a_filtered_out_finding_records_keeps_its_spelling`,
`test_a_padded_or_case_variant_table_key_keeps_its_version_and_source`,
`test_a_finding_naming_an_entry_twice_counts_once`,
`test_unmapped_findings_are_counted_by_rule_id`,
`test_the_frameworks_export_returns_the_coverage_document`,
`test_the_frameworks_csv_lists_every_entry_and_the_unmapped`,
`test_a_filtered_export_is_audited_with_the_framework_and_an_unfiltered_one_is_not`,
`test_the_filtered_html_names_the_filter_and_escapes_a_recorded_framework`,
`test_a_viewer_reads_and_a_stranger_is_refused`,
`test_a_closed_engagement_still_exports_a_filtered_report`.
Existing tests (`api/tests/test_report.py`) stay green: the unfiltered report's `summary` and
`findings` are unchanged; only `frameworks` and `unmapped` are new keys.

## Out of scope

- Findings → detections, the other Sprint 11 story (it needs the trace tables of spec 049, in open
  PR #119).
- A framework filter in the console, and a filtered report download there.
- A framework filter on the Navigator layer (`GET …/report/navigator` stays the engagement's ATLAS
  layer) and Navigator layers for frameworks other than ATLAS.
- Coverage of entries the mapping table could name but no finding references (the table maps rule
  keys, not entries, so it knows no complete entry list per framework).
