# Spec 036 — ModelScan adapter (phase 08, supply chain)

Sprint 9, story S9-1. Depends on: 005 (adapter contract), 012 (sandbox), 033 (the adapter-first
pattern), 034 (artefact intake), 035 (offline hand-over). Packages: `adapters/modelscan/`,
`core/khandaq-core/mappings/builtin.json`, `.github/workflows/ci.yml`, `docs/`.

## Goal

A model file can carry code: a pickle runs whatever its opcodes name when it is loaded. ModelScan
(Protect AI, Apache-2.0) reads such files **without loading them** and reports the operators that
would run. When this spec is done Khandaq has an adapter for it:

- a wrapper that is handed one stored model on standard input (the spec-035 hand-over), runs the
  pinned `modelscan` on it in a container without network, and translates ModelScan's own report
  into canonical findings;
- a pinned image, a manifest, a mapping-table entry and contract tests against reports recorded
  from the real tool.

The adapter is **not registered** by this spec: no run can be queued for it yet. Registering it
needs an offline run with one input instead of two, which changes how `runs.py` applies the scope
lock to stored content; that is spec 037 and is reviewed on its own (as 033 was split from 035).

ModelScan is a defensive scanner. The adapter contains no payload: it names the tool's command
and reads its report.

## User story

As an ML platform engineer I am handed a model file by a supplier. Before anyone loads it I want
to know whether loading it would execute code, checked on exactly the bytes the engagement
names, with the result in the same inbox as my other findings.

## Interface

- **Manifest** `adapters/modelscan/adapter.yaml`: `name: modelscan`, `version: "0.8.8"`, image
  `ghcr.io/sira-labs/khandaq-adapter-modelscan:0.8.8`, phase `08-supply-chain`, frameworks
  `atlas`, `owasp-llm-2025`, `nist-ai-rmf`, `offline: true`, `paces_requests: true`, severity
  table `CRITICAL→critical`, `HIGH→high`, `MEDIUM→medium`, `LOW→low`.
- **Image**: `requirements.txt` pins `modelscan==0.8.8`, `numpy==1.26.4` and the packages they
  resolved to. numpy 2 is not usable: ModelScan 0.8.8 calls a private numpy function that numpy 2
  removed, and then scans no `.npy` at all (found on the real tool).
- **Run request**: `inputs: {"model": {"sha256": …, "bytes": …}}`; the hand-over tar has the one
  member `model`. No run parameters.
- **Evidence**: `modelscan-report.json` (ModelScan's report, unchanged) and `scan-coverage.json`
  (what the wrapper handed the tool and what the tool says it scanned).
- **Findings**: one per reported issue. `rule_id` `modelscan.unsafe-operator`, the location is
  `<module>.<operator>` (logical) in the file or archive member (physical, as ModelScan names
  it: `model.zip:<member>`). A finding's identity is therefore the operator **in that member**:
  the same operator in two members is two findings with their own fingerprints, the same
  operator twice in one member is one. The member's name is shown cleaned and cut; the location
  also carries the SHA-256 of the name as reported, and likewise of module and operator, so two
  names that look alike when shown stay two findings. The title names the operator and the member,
  severity from the table, confidence `confirmed` (the operator is in the file; whether it is
  malicious is the assessor's judgement), evidence the report.
- **Mapping table**: rule `modelscan` → ATLAS `AML.T0010` (AI supply chain compromise),
  `AML.T0011` (user execution of an unsafe artefact), OWASP LLM 2025 `LLM03` (supply chain), NIST
  AI RMF `MEASURE-2.7`.

## Behaviour

1. **What is scanned.** ModelScan chooses its scanner by file name, and a file whose name it does
   not know is skipped without an error. The stored content has no name, so the wrapper names it
   from its first bytes: a zip archive (`PK`) is `model.zip`, a NumPy array file is `model.npy`,
   a pickle of protocol 2 or newer is `model.pkl`. Anything else is refused (exit 2): an HDF5 or
   TensorFlow file needs scanners this image does not carry, and a file that merely fails to look
   like a pickle must not be "scanned as a pickle" and come out clean.
2. **The tool decides.** The wrapper calls `modelscan --path <file> --reporting-format json
   --output-file <report>` and nothing else of the tool, from an empty directory (ModelScan reads
   a `modelscan-settings.toml` from where it is started). ModelScan's exit codes 0 (no issue) and
   1 (issues) are results; every other code fails the run.
3. **A scan that did not happen is not a clean scan.** The run fails (exit 2, no findings) when
   the report lists any error, when it lists no scanned file, when it is from another ModelScan
   version, when its issue counts contradict its issues, or when an issue has no operator, module
   or known severity.
4. **Coverage is on record.** For an archive ModelScan scans the members it has a scanner for
   (`.pkl`, `.npy`, …) and passes over the rest. `scan-coverage.json` lists the members scanned
   and counts and names the members not scanned, so a clean result can be read for what it is.
   An archive in which two members have the same name is refused before the tool runs (exit 2):
   ModelScan opens a member by name and would scan the last one for both. So is one with two
   names that ModelScan reports as the same (it tidies `a//b.pkl` to `a/b.pkl`); the coverage
   compares members under the reported name.
5. **Text from the file.** An operator or module name is text from the scanned file. In a finding
   it is limited to 100 characters of `[A-Za-z0-9_.-]`; anything else is shown as `?`. No message
   on standard error repeats text from the file.
6. **Hand-over** as in spec 035: exactly the declared member, a regular file, of the declared
   size and SHA-256; standard output carries the evidence tar and nothing else.
7. **Invariants.** The model is never loaded, unpickled or imported by the wrapper or by
   ModelScan. The container has no network. `scope.py`, `audit.py`, the ledger and `runs.py` are
   not modified.

## Limits, stated plainly

- A clean result means: ModelScan 0.8.8 found none of the operators on its list in the files it
  scanned. It is not a statement about members it passed over, about formats it has no scanner
  for, or about operators not on its list.
- Keras (`.h5`, `.keras`) and TensorFlow SavedModel files are refused: their scanners need
  TensorFlow in the image. Protocol 0 and 1 pickles are refused.
- The second scanner and the consensus between the two (ModelAudit) come after this.

## Acceptance criteria

- [x] The parser turns a report recorded from ModelScan 0.8.8 into schema-valid findings with the
      mapping, severity and evidence reference above, and yields none for a clean report.
- [x] A report with errors, with nothing scanned, from another version, with contradicting counts
      or with a malformed issue is refused: exit 2 and no findings file.
- [x] With the pinned ModelScan installed, the wrapper scans a synthetic pickle, array file and
      archive handed over on standard input, finds the flagged operator in each, and reports a
      clean file as clean.
- [x] Content it cannot name, and content ModelScan cannot scan, end in exit 2 without findings.
- [x] `scan-coverage.json` names an archive's unscanned members.
- [x] An archive with two members of one name is refused; the same operator in two members is
      two findings.
- [x] The manifest validates; the image's packages are pinned; CI runs the tests with the real
      tool and fails if any is skipped.
- [x] `modelscan` is in the mapping table and not in the run registry.

## Test cases

Contract (`adapters/modelscan/tests/test_contract.py`, recorded reports in `fixtures/`):
`test_recorded_reports_become_schema_valid_findings`, `test_a_clean_report_has_no_findings`,
`test_reports_that_cannot_be_trusted_are_refused` (errors, nothing scanned, other version,
contradicting counts, malformed issue, not JSON), `test_text_from_the_file_is_bounded`,
`test_translate_writes_findings_or_exits_2`, `test_the_manifest_matches_the_wrapper`.
With the pinned tool (`adapters/modelscan/tests/test_run.py`):
`test_a_flagged_pickle_array_and_archive_are_found`, `test_a_clean_model_is_clean`,
`test_content_that_cannot_be_named_is_refused`, `test_content_modelscan_cannot_scan_is_refused`,
`test_an_archive_records_what_was_not_scanned`,
`test_the_hand_over_takes_exactly_the_declared_model`,
`test_nothing_but_the_tar_is_on_standard_output`,
`test_a_settings_file_in_the_model_cannot_steer_the_scan`,
`test_the_recorded_fixtures_are_what_the_tool_writes`.
API (`api/tests/test_adapter_registry.py`): `test_modelscan_is_not_runnable_yet`.
Core (`core/khandaq-core/tests/core.rs`):
`a_model_file_that_runs_code_is_mapped_to_the_supply_chain`.
Security: every sample is synthetic and inert. The flagged samples name `builtins.getattr`
applied to a string, which ModelScan lists as unsafe and which does nothing.

## Out of scope

- Registering the adapter and offline runs with one input (spec 037).
- ModelAudit and the consensus of two scanners; AI-BOM (later Sprint 9 specs).
- Keras and TensorFlow formats (a larger image; when a pilot needs them).
