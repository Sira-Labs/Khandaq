# Spec 037 — ModelScan runs on stored content: offline runs with one input

Sprint 9, story S9-2. Depends on: 034 (stored content of `model_artifact` targets), 035 (offline
runs: the sandbox without network, the hand-over on standard input), 036 (the ModelScan
adapter). Packages: `api/src/khandaq/`, `adapters/art/`, `adapters/modelscan/`, `api/tests/`,
`.github/workflows/`, `docs/`.

## Goal

Phase 08 becomes runnable. When this spec is done:

- An operator starts a `modelscan` run on a `model_artifact` target. The target must be in
  scope, its digest must be named by an allow rule, and its content must be stored (spec 034),
  exactly as for the model of an `art` run. There is no second target.
- The worker hands the one verified content to the pinned ModelScan image in a container that
  has no network at all (the spec-035 sandbox) and gets back ModelScan's report, the scan
  coverage and the canonical findings.
- An offline adapter declares which stored contents it is handed. `art` declares the model and
  the dataset, `modelscan` the model only. Nothing else about an `art` run changes.
- `modelscan` is in the run registry and its image is built by the release.

## User story

As an assessor of a model file I am authorised to examine, I let ModelScan read the exact file
the statement of work names, without the file leaving the Khandaq deployment and without
anything in it being loaded, and I get what it would run in the same inbox as my other findings.

## Interface

- **Manifest field** `inputs` (`AdapterManifest.inputs`, `adapter.yaml`): the stored contents an
  offline adapter is handed, by name, in order. Allowed names are `model` (the content of the
  run's own `model_artifact` target) and `dataset` (the content of the `dataset` target named in
  `dataset_target_id`). An offline adapter declares at least `model`; an adapter that is not
  offline declares none. `art`: `[model, dataset]`. `modelscan`: `[model]`.
- **Registry**: `modelscan` 0.8.8, image `ghcr.io/sira-labs/khandaq-adapter-modelscan:0.8.8`,
  `offline: true`, `inputs: [model]`, `paces_requests: true` (it sends nothing), no credential.
- **Run parameters** for `modelscan`: none of its own. Under a rate cap the scope lock wants
  `rate_per_minute` from every run, this one included (unchanged, spec 035).
  `dataset_target_id` is refused: the adapter takes no dataset, and a run must not name a
  target it does not use.
- **Run request**: `inputs` names exactly the declared contents by digest and size, here
  `{"model": {"sha256": …, "bytes": …}}`. The hand-over tar has exactly those members.
- **Audit**: `run.started` records the digest of each declared input, here `{"model": …}`.
- **Release**: `khandaq-adapter-modelscan` is built with the tag of its `adapter.yaml`.

## Behaviour

1. **The scope lock decides every content a run is handed, and only those.** For each name in
   the adapter's `inputs`: the target must pass the scope lock, an allow rule must name its
   digest (a rule that lets it in by `location` alone is not enough), and its content must be
   stored. This is spec 035's rule, applied per declared input instead of to a fixed pair. The
   invariant: no content reaches a container unless the scope names its digest.
2. **No undeclared target.** A run of an adapter whose `inputs` has no `dataset` is rejected if
   its parameters carry `dataset_target_id` (422 path as for every refusal: the run is recorded
   `rejected` with the reason and audited). The dataset would not be checked, so it must not
   appear in a run's record as if it had been.
3. **The claim checks again** (unchanged): the worker runs the same refusal at claim time, on
   what is true then.
4. **The hand-over is exactly the declared inputs.** The worker reads each declared content and
   gets it only if it still matches the digest its target declares (spec 034); the runner tars
   them in name order. A manifest that is offline and declares no input, an unknown input name,
   or inputs on an adapter that is not offline is invalid and fails the registry check.
5. **Everything else is spec 035 and 036**: the container has no network, a read-only root, a
   sized scratch space; the wrapper names the content from its first bytes, fails closed, and
   records the coverage.

## Acceptance criteria

- [x] `modelscan` is registered; its manifest equals `adapters/modelscan/adapter.yaml`.
- [x] A `modelscan` run on a `model_artifact` target that is in scope by digest and stored is
      queued; the worker hands the runner exactly `{"model": <the verified bytes>}`, the request
      names that one input, and `run.started` records its digest.
- [x] It is rejected and audited when the target is not a `model_artifact`, when no allow rule
      names its digest, when no content is stored, and when `dataset_target_id` is given.
- [x] Content that no longer matches its digest fails the run before the runner.
- [x] `art` runs are unchanged: both contents, both checks, the same request and audit record.
- [x] A manifest with inconsistent `offline` and `inputs` is reported as invalid.
- [x] The release builds the ModelScan image; CI validates the manifest.

## Test cases

Unit (`api/tests/test_adapter_registry.py`, `test_docker_runner.py`): the manifest rules for
`inputs`; `modelscan` and `art` in the registry with their inputs; the registry equals
`adapter.yaml`, `inputs` included; the CI validator knows the same rules; the runner hands over
exactly the declared names.
Integration (`api/tests/test_offline_runs.py`, Postgres, a recording runner):
`test_a_one_input_run_is_queued_and_hands_over_the_model_only`,
`test_a_one_input_run_needs_its_model_in_scope_by_digest_and_stored`,
`test_a_one_input_run_names_no_dataset`, `test_tampered_content_fails_a_one_input_run`, and the
existing spec-035 tests, unchanged, for `art`.
Security: the negative tests above are the scope-lock invariant for the one input; the
location-only test of spec 035 is run for `modelscan` too.

## Out of scope

- A console launcher for offline runs (picking the dataset target, showing the coverage): its
  own story in this sprint.
- ModelAudit and the consensus of the two scanners, AI-BOM: the next stories of sprint 9.
- Keras and TensorFlow files (their scanners need TensorFlow in the image): spec 036's follow-up.
- Running the image on a Docker host: the nightly sandbox has none; the wrapper is tested with
  the pinned tool, the hand-over with the runner's own tar (as for `art`).
