# Spec 044 — The engagement's AI-BOM (CycloneDX 1.7 ML-BOM)

Sprint 9, story S9-9. Depends on: 001 (targets), 034 (artefact intake: digests and stored
content), 036/037/040 (the model scanners and the versions their runs record), 041 (what the
scanners report on a model). Packages: `api/src/khandaq/`, `api/tests/`, `docs/`.

## Goal

When this spec is done an engagement can be exported as an **AI bill of materials** in
CycloneDX 1.7 JSON (ML-BOM): one component per `model_artifact` and `dataset` target, the
hashes of the content Khandaq actually holds, the tools that examined the engagement with the
versions they ran as (the scanner runs record them), and every canonical finding of the
engagement attached to the component it was raised against. The document is generated from
what Khandaq already stored; nothing is scanned, fetched or recomputed for it.

This is a read: the scope lock, the audit log's append-only rule, the ledger and the findings
are untouched, except for one audit entry that records the export (as report exports do).

## User story

As an ML platform engineer I want the inventory of the models and datasets in an engagement
together with the scanners that ran and what they found, in the CycloneDX ML-BOM format, so I
can feed it into the admission gate in CI and to a customer's supply-chain inventory.

## Interface

- **Route** `GET /api/engagements/{engagement_id}/bom`, any member of the engagement (the same
  access as the report). Response: the CycloneDX 1.7 JSON document below, media type
  `application/vnd.cyclonedx+json`. `404` for an unknown engagement, `403` for a non-member.
- **Audit** one entry per export: action `bom.exported`, detail
  `{"spec_version": "1.7", "components": <n>, "vulnerabilities": <m>}`, committed **before** the
  response is sent (a failed audit write fails the export). The route reads nothing else and
  writes no other row.
- **Document** (`bomFormat: "CycloneDX"`, `specVersion: "1.7"`, `version: 1`):
  - `serialNumber`: `urn:uuid:<uuid5(NAMESPACE_URL, "khandaq:bom:<engagement id>:<instant>")>`
    where `<instant>` is the full export instant in UTC (subsecond precision included) — a new
    identifier for each export, and the same identifier only for the same state at the same
    exact instant.
  - `metadata.timestamp`: UTC, ISO 8601 with `Z`, second precision.
  - `metadata.tools.components`: Khandaq itself (`type: "application"`, `name: "khandaq"`,
    `version` = the package version of `/api/version`), then one component per distinct
    `(adapter, adapter_version)` among the engagement's **succeeded** runs, sorted by adapter
    and version: `type: "application"`, `name: "khandaq-adapter-<adapter>"`, `version` when
    the run recorded one.
  - `metadata.component`: the engagement as the root application — `type: "application"`,
    `bom-ref: "engagement:<id>"`, `name` = the engagement's name, properties
    `khandaq:engagement_id`, `khandaq:engagement_state`, and `khandaq:client` /
    `khandaq:authorisation_ref` when set.
  - `components`: one per `model_artifact` and `dataset` target of the engagement, ordered by
    `created_at` then `id`:
    - `type`: `"machine-learning-model"` for `model_artifact`, `"data"` for `dataset`;
    - `bom-ref`: `"target:<target id>"`; `name`: the target id (a target has no name; its
      identity is the digest);
    - `hashes`: `[{"alg": "SHA-256", "content": <64 lower-case hex>}]` **only when content is
      stored** (its sha256 is the digest the target declares, checked at intake, spec 034);
    - `properties` (name/value strings, sorted by name): `khandaq:target_id`,
      `khandaq:target_type`, `khandaq:content_stored` (`"true"`/`"false"`),
      `khandaq:content_bytes` when stored, `khandaq:declared_digest` when the target declares
      one (`sha256:…`), `khandaq:location` when the target names one (a URL without its
      userinfo, query or fragment — see Behaviour 5), and `khandaq:scanned_by`
      when succeeded runs exist on the target (`adapter@version` or `adapter`, comma-joined,
      sorted).
  - `vulnerabilities`: one per canonical finding of the engagement, ordered by severity
    (critical → info) then id:
    - `bom-ref`: `"finding:<finding id>"`, `id`: the finding's `rule_id` (else its id),
      `source: {"name": "khandaq"}`, `description`: its title (else rule_id, else id);
    - `ratings: [{"severity": <critical|high|medium|low|info>}]`;
    - `analysis.state`: `resolved` for `fixed`, `false_positive` for `false_positive`,
      `in_triage` for `open`, `triaged` and `accepted_risk`;
    - `affects: [{"ref": …}]`: the `target:` ref of the finding's own run's target when that
      target is one of the engagement's components, else `engagement:<id>`;
    - `properties`: `khandaq:finding_id`, `khandaq:finding_status`, `khandaq:confidence`,
      `khandaq:rule_id` when set, `khandaq:mappings` when mapped (comma-joined
      `framework:id`, sorted), `khandaq:also_found_by` when non-empty (comma-joined, sorted).

## Behaviour

1. **What is in it, is what is stored.** The engagement's own fields, its targets, stored
   content, succeeded runs and canonical findings are read from one repeatable-read snapshot
   (as the report is, spec 043), so a run or an activation finishing during the export is in
   all parts or in none; the request's transaction is ended first so the export holds one
   pooled connection.
2. **Only verified hashes are hashes.** `hashes` appears only for content Khandaq holds (its
   sha256 matched the target's declared digest at intake). A target that declares a digest but
   has no stored content gets no `hashes` entry: its declared digest is a property
   (`khandaq:declared_digest`), not a claim about bytes Khandaq has seen. A target that names
   only a `location` is listed with neither; Khandaq never fetched it and does not claim to
   have it.
3. **Tools are what ran.** Only succeeded runs put a tool in `metadata.tools`, with the
   adapter version recorded on the run. A failed run examined nothing that the BOM reports.
4. **Every finding is listed once, against something.** Canonical findings only (duplicates
   and non-canonical sightings are not repeated). A finding is attached to the component of
   its own run's target when that target is a model or dataset of this engagement; otherwise
   it is attached to the engagement root. Nothing is dropped and nothing is re-mapped; the
   mappings are the ones recorded on the finding (spec 020).
5. **Read-only and bounded.** The export creates no finding, runs nothing, decrypts no
   content and returns no artefact bytes or credentials. It contains ids, sizes, digests,
   names, titles and rule ids from stored rows only. A `location` with a host is emitted
   without userinfo, query string or fragment (`https://user:pw@host/p?X-Amz-Signature=…`
   becomes `https://host/p`, `//user:pw@host/p` becomes `//host/p`), and a plain location (a
   path, no scheme or host) keeps its path without a `user[:password]@` prefix, query string
   or fragment, so a secret or a presigned URL's signature never leaves in the document.
   Whether a location has a host is the `//` after its scheme (RFC 3986), not a `://`
   anywhere in the string: a plain location whose query names a URL stays a plain location. A
   secret inside a path segment (`https://host/<token>/model.bin`) cannot be told from a name
   and is not detected: a target's location carries no credentials in its path. A location
   that does not parse as a URL (a non-numeric or out-of-range port, an unbalanced IPv6
   bracket) is left out rather than repeated raw. No file is written.
6. **Fail closed on the audit write.** Like a report export, the `bom.exported` entry is
   committed before the document leaves; if the audit write fails the response is an error.
7. **Invariants.** A non-member is refused as on every engagement route (`403`), an unknown
   engagement is `404`. The scope lock, `scope.py`, `runs.py`, `audit.py`, the ledger and the
   evidence store are not modified; no migration.

## Acceptance criteria

- [x] `GET …/bom` returns a CycloneDX 1.7 JSON document with `bomFormat`, `specVersion`,
      `version`, `serialNumber`, `metadata.timestamp`, `metadata.tools.components`,
      `metadata.component` and the media type above.
- [x] A stored model and dataset each appear as a component of the right type, with the
      SHA-256 hash, bytes and properties; a model with a declared digest but no stored content
      has no `hashes` and `khandaq:content_stored: "false"`; an LLM endpoint target does not
      appear as a component.
- [x] Succeeded runs put their adapters and versions in `metadata.tools`; failed runs do not;
      `khandaq:scanned_by` names the scanners of a target.
- [x] Canonical findings appear as vulnerabilities with severity, analysis state and affects
      pointing at their target's component or the engagement root; a finding on an LLM endpoint
      points at the engagement; duplicates are not listed.
- [x] The export writes exactly one `bom.exported` audit entry with the counts and commits it;
      it creates no finding and changes no existing row.
- [x] A viewer may read it; a non-member gets `403`; an unknown engagement gets `404`.
- [x] The document contains no artefact bytes and no credential, and two exports of the same
      state at the same timestamp are identical apart from nothing.

## Test cases

Unit (`api/tests/test_bom.py`, no database): `test_the_document_is_cyclonedx_17`,
`test_a_stored_model_is_a_component_with_its_verified_hash`,
`test_a_declared_digest_without_content_is_not_a_hash`,
`test_a_dataset_is_data_and_an_llm_endpoint_is_no_component`,
`test_succeeded_runs_name_the_tools_and_scanners`,
`test_findings_attach_to_their_component_or_the_engagement`,
`test_finding_properties_carry_its_mappings_and_sources`,
`test_analysis_state_follows_the_finding_status`,
`test_the_same_state_and_time_give_the_same_document`,
`test_targets_and_findings_are_ordered`,
`test_non_canonical_findings_are_not_listed`, `test_a_location_carries_no_credentials`,
`test_a_malformed_location_is_left_out_instead_of_failing_the_export`,
`test_a_plain_location_loses_its_query_and_fragment`,
`test_a_scheme_relative_location_loses_its_userinfo`,
`test_a_plain_location_loses_its_userinfo`,
`test_a_plain_location_with_a_url_in_its_query_loses_its_userinfo`.

Integration (`api/tests/test_bom_api.py`, Postgres, findings stored through the run path with
the ScannerRunner stand-in): `test_bom_of_an_engagement`, `test_bom_export_is_audited_once`,
`test_bom_is_read_only`, `test_bom_access_and_media_type`,
`test_bom_lists_a_deduplicated_finding_once`, `test_bom_carries_no_target_credential`,
`test_bom_fails_closed_when_the_audit_write_fails`.

Security: the access tests; a test that neither stored content nor the credential appears in
the exported document; all samples synthetic.

## Limits, stated plainly

- The document is assembled by Khandaq from its own records; it is not produced by a tool
  such as Cisco aibom or the OWASP AIBOM Generator. Those read a source tree or fetch model
  metadata from the network — neither exists in this sandbox; a later spec can add them as an
  adapter with its own input.
- A BOM is an inventory, not a judgement: a component with no findings was not necessarily
  scanned (see `khandaq:scanned_by` and `metadata.tools`).
- A vulnerability's `id` is its finding's `rule_id`, so two canonical findings from the same
  rule (different subjects) share an `id`; `bom-ref` (`finding:<finding id>`) is what
  identifies each entry. A consumer keying on `(source.name, id)` sees the rule, not the
  finding.
- No signature. Binding the BOM to the ledger pin, signing it and an SPDX 3.0 AI rendering are
  follow-ups.

## Out of scope

- The BOM as a download in the console and a link in the exported report: a later story.
- Adapter-generated BOMs (Cisco aibom, OWASP AIBOM Generator, ModelAudit `--sbom`): they need
  a source tree or network input and are a spec of their own.
- The guardrail-regression harness: the next story of sprint 9.
