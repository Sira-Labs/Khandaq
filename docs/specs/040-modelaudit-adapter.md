# Spec 040 — ModelAudit adapter (phase 08, the second scanner)

Sprint 9, story S9-5. Depends on: 005 (adapter contract), 012 (sandbox), 034 (artefact intake),
035 (offline hand-over), 036 (the ModelScan adapter this mirrors), 037 (offline runs with one
input). Packages: `adapters/modelaudit/`, `api/src/khandaq/adapters/registry.py`,
`core/khandaq-core/mappings/builtin.json`, `.github/workflows/`, `api/tests/`, `docs/`.

## Goal

One scanner's list is one opinion. ModelAudit (promptfoo, MIT) reads a model file **without
loading it**, like ModelScan, with its own scanners and its own rules. When this spec is done
Khandaq has it as a second adapter for the same stored model:

- a wrapper that is handed one stored model on standard input (the spec-035 hand-over), runs the
  pinned `modelaudit` on it in a container without network, and translates ModelAudit's own
  report into canonical findings;
- a pinned image, a manifest, a mapping-table entry, contract tests against reports recorded
  from the real tool, and tests that run the real tool;
- the adapter is **registered**: a `modelaudit` run is queued, checked and handed its model
  exactly as a `modelscan` run is (spec 037). No rule of `runs.py` or `scope.py` changes.

ModelAudit is a defensive scanner. The adapter contains no payload: it names the tool's command
and reads its report. Comparing the two scanners' results (the consensus) is the next spec.

## User story

As an ML platform engineer I do not want to rely on one tool's list of what is dangerous in a
model file. I run a second, independent scanner on exactly the same bytes and get its findings
in the same inbox.

## Interface

- **Manifest** `adapters/modelaudit/adapter.yaml`: `name: modelaudit`, `version: "0.2.60"`,
  image `ghcr.io/sira-labs/khandaq-adapter-modelaudit:0.2.60`, phase `08-supply-chain`,
  frameworks `atlas`, `owasp-llm-2025`, `nist-ai-rmf`, `offline: true`, `inputs: [model]`,
  `paces_requests: true`, severity table `critical→critical`, `warning→medium`, `info→info`,
  `debug→info`. The registry holds the same manifest.
- **Image**: `python:3.12-slim`; `requirements.txt` pins `modelaudit==0.2.60` and every package
  it resolved to, each exactly.
- **Run request**: `inputs: {"model": {"sha256": …, "bytes": …}}`; the hand-over tar has the one
  member `model`. No run parameters; `dataset_target_id` is refused (spec 037).
- **Evidence**: `modelaudit-report.json` (ModelAudit's report, unchanged) and
  `scan-coverage.json` (what the tool was handed, its version, the scanners it used, its checks
  by outcome with the skipped ones named, and an archive's members).
- **Findings**: one per reported issue. `rule_id` is `modelaudit.<code>`, where the code is
  ModelAudit's own rule code (`S115`, `NON_ALLOWLISTED_GLOBAL`), or its issue type where it
  gives no code (`numpy_check`). The location is the file or archive member as ModelAudit
  names it (`model.zip:<member>`, physical) and what was named there (the imported name such
  as `builtins.getattr`, else the code; logical). Both carry the SHA-256 of the name as
  reported, as in spec 036. Severity from the table, confidence `firm`, evidence the report.
- **Mapping table**: rule `modelaudit` → ATLAS `AML.T0010`, `AML.T0011`, OWASP LLM 2025
  `LLM03`, NIST AI RMF `MEASURE-2.7` (the supply-chain entry ModelScan has).
- **Release**: `khandaq-adapter-modelaudit` is built with the tag of its `adapter.yaml`.

## Behaviour

1. **What is scanned.** The stored content has no name. ModelAudit goes by the content, but
   reports a name that disagrees with it as an issue of its own, so the wrapper names the file
   from its first bytes as spec 036 does: a zip archive is `model.zip`, a NumPy array file
   `model.npy`, a pickle of protocol 2 or newer `model.pkl`. Anything else is refused (exit 2):
   these are the formats this image is tested on, and a scan of anything else would be a claim
   nobody checked.
2. **The tool decides, in an environment of its own.** The wrapper calls `modelaudit scan <file>
   --strict --no-triage --format json --output <report>` and nothing else of the tool.
   `--strict` turns off the allow-list that lowers severities and the result cache.
   The tool's environment holds `PATH`, a `HOME` in the scratch space, and the switches that
   turn its telemetry off; nothing else of the container's environment, so no key it would send
   findings to a model provider with. It is started from an empty directory. Exit codes 0 (no
   issue) and 1 (issues) are results; every other code fails the run.
3. **A scan that did not happen is not a clean scan.** The run fails (exit 2, no findings) when
   the report is not about exactly one file, says the scan had errors, did not succeed or did
   not cover the whole file, lists no scanned file or no scanner, or holds an issue without a
   known severity, a message or a location inside the model. A scan that stopped half way (a
   cut-off pickle) is refused whole: what it found until then is not the whole picture.
4. **The version is checked, not assumed.** ModelAudit's report does not say which version
   wrote it. The wrapper reads the installed version before it runs the tool and refuses
   anything but the pin, so findings are never attributed to a version that did not produce
   them.
5. **One thing, one finding.** ModelAudit reports some things twice at two severities (a check
   and its summary). Issues with the same rule, place and name are one finding at the highest
   of their severities. Where in the member the tool stood (`(pos 98)`) and the wrapper's own
   directory are not part of the location.
6. **Coverage is on record.** `scan-coverage.json` names the checks ModelAudit skipped and, for
   a plain zip, the members it gave no type (it has no scanner for them); the number of members
   in an archive is recorded either way. A clean result does not cover a skipped check or such
   a member.
7. **Text from the file.** A name or message is text from the scanned file. In a finding it is
   cut and limited to a small alphabet; anything else is shown as `?`. No message on standard
   error repeats text from the file. A `.modelaudit.toml` in the scratch space does not steer
   the scan (the tool reads one for interactive text scans only; tested).
8. **Hand-over** as in spec 035: exactly the declared member, a regular file, of the declared
   size and SHA-256; standard output carries the evidence tar and nothing else.
9. **Invariants.** The model is never loaded, unpickled or imported by the wrapper or by
   ModelAudit. The container has no network. `scope.py`, `runs.py`, `audit.py` and the ledger
   are not modified: the adapter is one more entry in the registry, under the rules of spec 037.

## Limits, stated plainly

- A clean result means: ModelAudit 0.2.60 reported nothing for the file in a strict scan. It is
  not a statement about checks it skipped, members it had no scanner for, or what its rules do
  not know.
- ModelAudit has scanners for many more formats (Keras, ONNX, safetensors, GGUF, …). This image
  is tested on three and refuses the rest; widening it is a spec with samples for each format.
- The image is large (ModelAudit installs cloud-storage clients it never uses here). The
  container has no network, so they reach nothing.
- The image has not been run on a Docker host by the nightly sandbox (it has none); the release
  builds it, and the tests run the same pinned packages.

## Acceptance criteria

- [x] The parser turns reports recorded from ModelAudit 0.2.60 into schema-valid findings with
      the mapping, severity and evidence reference above, and yields none for a clean report.
- [x] A report with errors, without success, with incomplete coverage, with nothing scanned,
      not about one file, or with a malformed issue is refused: exit 2 and no findings file.
- [x] With the pinned ModelAudit installed, the wrapper scans a synthetic pickle, array file
      and archive handed over on standard input, finds the flagged operator in each, and
      reports a clean file as clean.
- [x] Content it cannot name, and content ModelAudit cannot read to the end, end in exit 2
      without findings.
- [x] The tool's environment holds only the five variables above; another installed version is
      refused.
- [x] `scan-coverage.json` names skipped checks and a plain zip's members without a type.
- [x] The manifest validates and equals the registry; every line of the image's requirements is
      an exact pin; CI runs the tests with the real tool and fails if any is skipped.
- [x] A `modelaudit` run is queued, handed the model only and refused where a `modelscan` run
      is; the release builds its image.

## Test cases

Contract (`adapters/modelaudit/tests/test_contract.py`, recorded reports in `fixtures/`):
`test_recorded_reports_become_schema_valid_findings`,
`test_every_severity_of_the_tool_has_a_place`, `test_a_clean_report_has_no_findings`,
`test_one_thing_reported_twice_is_one_finding_at_the_higher_severity`,
`test_names_that_look_alike_when_shown_stay_two_findings`,
`test_reports_that_cannot_be_trusted_are_refused`, `test_text_from_the_file_is_bounded`,
`test_translate_writes_findings_or_exits_2`,
`test_the_coverage_names_what_a_clean_result_does_not_cover`,
`test_the_manifest_matches_the_wrapper`.
With the pinned tool (`adapters/modelaudit/tests/test_run.py`):
`test_a_flagged_pickle_array_and_archive_are_found`, `test_a_clean_model_is_clean`,
`test_content_that_cannot_be_named_is_refused`,
`test_content_modelaudit_cannot_read_to_the_end_is_refused`,
`test_the_same_operator_in_two_members_is_two_findings`,
`test_the_hand_over_takes_exactly_the_declared_model`,
`test_nothing_but_the_tar_is_on_standard_output`,
`test_the_tool_gets_an_environment_of_its_own`,
`test_a_configuration_file_beside_the_model_cannot_steer_the_scan`,
`test_another_version_of_the_tool_is_refused`,
`test_the_recorded_fixtures_are_what_the_tool_writes`.
API (`api/tests/test_adapter_registry.py`, `test_offline_runs.py`):
`test_modelaudit_is_a_registered_offline_adapter_with_one_input`,
`test_a_modelaudit_run_is_handed_the_model_only_and_under_the_same_lock`, and the existing
registry-equals-`adapter.yaml` test, which now covers this manifest.
Core (`core/khandaq-core/tests/core.rs`): `modelaudit_rules_use_the_tools_supply_chain_entry`.
Security: every sample is synthetic and inert (`samples.py`: `builtins.getattr` applied to a
string, which does nothing). The negative API test is the scope-lock invariant for this
adapter: no digest rule, out of scope, wrong target type and a named dataset are all rejected.

## Out of scope

- The consensus of ModelScan and ModelAudit (which findings both report, which only one): the
  next spec of sprint 9.
- More formats; ModelAudit's SBOM output (`--sbom`), which belongs to the AI-BOM story.
- Running the image on a Docker host (as for `art` and `modelscan`).
