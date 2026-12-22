# Spec 058 — Digest-pinned adapter images

Sprint 12, story S12-4 (the platform item offered in `handover.md` §7: "Digest-pinned adapter images
(pin by sha256, not just tag)"). Depends on: 005 (the adapter manifest and its image), 012
(`DockerRunner`), 023 (deployment status). Packages: `api/src/khandaq/adapters/`,
`api/src/khandaq/settings.py`, `api/src/khandaq/deployment.py`, `api/src/khandaq/routers/adapters.py`,
`api/src/khandaq/schemas.py`, `api/src/khandaq/runs.py`, `api/src/khandaq/models.py`, a migration,
`adapters/_tooling/`, `deploy/`, `docs/`.

## Goal

An adapter container is started from an image **digest** (`repo@sha256:<64 hex>`), not only from a
tag, when the installation pins one. A tag is a pointer: whoever can push to the registry can move
`…:0.17.0` to different bytes, and a run would silently execute them in the engagement's sandbox.
A digest is the content: Docker pulls and starts it only if it hashes to that value, and refuses
otherwise. The pin comes from the adapter's manifest or from `KHANDAQ_ADAPTER_DIGESTS` on the api
and worker (the operator's pin of what a release built — the digests exist only after the release
run built the images). A run records the reference it was started from, `GET /api/adapters` shows
each adapter's effective pin, and `GET /api/deployment` shows which adapters run unpinned.

The pin only narrows what runs: it changes no scope check, no audit entry, no ledger entry, no run
request and no route contract.

## User story

As the operator of a Khandaq deployment I copy the digests of the adapter images a release built
into `KHANDAQ_ADAPTER_DIGESTS`, restart the api and the worker, and read `GET /api/deployment` to
see that every adapter runs pinned — so a moved tag cannot change what runs against a client's
system, and a run's record says exactly which image bytes it used.

## Interface

- **`AdapterManifest.image_digest: str | None = None`** (`adapters/manifest.py`): an optional
  pin in the manifest — `sha256:` followed by exactly 64 lowercase hex digits. `problems()` and
  `adapters/_tooling/validate_manifests.py` refuse any other value; the drift test compares it with
  `adapters/<tool>/adapter.yaml` (`image_digest`, optional). The runtime reads the registry entry
  (`api/src/khandaq/adapters/registry.py`), not the YAML: a manifest pin needs the same value in
  both places. No adapter ships a pin in this spec: the digests depend on the release build.
- **Setting `KHANDAQ_ADAPTER_DIGESTS`** (`Settings.adapter_digests`, default empty): comma-separated
  `<adapter>=sha256:<64 hex>` entries, e.g.
  `garak=sha256:0123…,mcp-scanner=sha256:4567…`. `Settings.adapter_digest_map()` parses it into
  `{adapter: digest}`. Checked in `validate_runtime()` in **every** environment: an entry without
  `=`, a value that is not a digest, an adapter named twice, a name the registry does not know, or
  a builtin adapter (nothing to pin) raise `RuntimeError`, as a broken mapping overlay does — a
  typo must not leave an adapter silently unpinned. An operator entry **wins over** the manifest's
  `image_digest`.
- **`adapters.docker.image_reference(image, digest) -> str`**: `image` with its tag removed and
  `@<digest>` appended when a digest is given; `image` unchanged without one (or when it already
  carries `@sha256:…`). `ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0` with
  `sha256:<64>` → `ghcr.io/sira-labs/khandaq-adapter-garak@sha256:<64>`.
  **`DockerRunner.image_ref()`** is that for its own manifest and settings, and is what `create`
  is given for a networked and for an offline run (the last argument of the `docker create` call).
- **`runs.adapter_image`** (new column, `text`, nullable; migration 0020
  `0020_run_adapter_image`): the image reference the run was started from, written with
  `docker_daemon` before the first container exists. `RunOut.adapter_image: str | None`.
- **`GET /api/adapters`** (`AdapterOut`): `image: str | None` (the manifest's tag reference; `null`
  for the builtin echo) and `image_digest: str | None` (the effective pin: the operator's entry,
  else the manifest's, else `null`).
- **`settings_summary`** (`deployment.py`, so in `GET /api/deployment` for the api and each worker):
  `"adapter_images": {"pinned": [names sorted], "unpinned": [names sorted]}` over the container
  adapters of the registry.
- **`deploy/README.md`** section "Pinning adapter images by digest" (how to read a digest,
  `docker buildx imagetools inspect ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0`, and set the
  variable on the api **and** the worker); **`deploy/.env.example`** entry for the variable.

## Behaviour

1. **Resolution.** For a container adapter: `adapter_digest_map().get(name)` if present, else
   `manifest.image_digest`, else none. With none the reference is the manifest's tag reference, as
   before. The builtin `echo` has no image and no pin.
2. **One reference for every container run.** `DockerRunner.adapter_args` (networked run) and
   `DockerRunner.offline_args` (offline run) both end with `self.image_ref()` instead of
   `manifest.image`. Docker itself enforces the digest: `docker create repo@sha256:…` fails if the
   image content differs or cannot be pulled. The runner never falls back to the tag when a pin is
   set.
3. **Recorded before the first container.** In `execute_run`, where `docker_daemon` is written
   before any container exists, `run.adapter_image = active.image_ref()` is written and committed
   in the same transaction. A run that never reached a runner (rejected, builtin, failed earlier)
   keeps `null`. `RunOut` carries `adapter_image` beside `adapter_version`.
4. **Visible pins.** `GET /api/adapters` shows `image` and the effective `image_digest` for every
   adapter. `settings_summary` (spec 023) lists the container adapters as `pinned` or `unpinned`, so
   `GET /api/deployment` says at a glance whether a worker runs unpinned adapters.
5. **Fail closed on a bad setting.** `validate_runtime()` refuses a malformed entry, a duplicate
   adapter name, an unknown adapter name or a builtin adapter name in every environment (`dev`,
   `test`, `prod`), checking the registry of the running build.
6. **Invariant.** The pin narrows nothing but the image bytes: the scope lock, the audit log, the
   evidence ledger and the run request are untouched; no digest is secret; a failed pull of a
   pinned image fails the run (`RunnerError` → `failed`, as for an unknown tag today).

## Acceptance criteria

- [x] `KHANDAQ_ADAPTER_DIGESTS=garak=sha256:<64>` makes `docker create` end with
      `ghcr.io/sira-labs/khandaq-adapter-garak@sha256:<64>` for a networked and for an offline run;
      the tag never appears in that argument.
- [x] Without an env entry the manifest's `image_digest` is used; with both, the env entry wins.
- [x] A malformed manifest `image_digest` is reported by `problems()` and by
      `adapters/_tooling/validate_manifests.py`; a malformed or unknown `KHANDAQ_ADAPTER_DIGESTS`
      entry raises in `validate_runtime()` in dev as in prod.
- [x] A container run records `runs.adapter_image` (the tag reference when unpinned, the digest
      reference when pinned); migration 0020 adds the column to an install at 0019 and its
      downgrade drops it.
- [x] `GET /api/adapters` shows `image` and the effective `image_digest`; `settings_summary` shows
      `adapter_images.pinned` / `.unpinned`.
- [x] `deploy/README.md` and `deploy/.env.example` describe the variable; `ruff check`,
      `ruff format --check`, `mypy`, `validate_manifests.py` and the api tests pass.

## Test cases

Unit (`api/tests/test_docker_runner.py`): `the_pinned_digest_is_the_image_docker_creates` (env pin,
networked run; last create arg is `repo@sha256:…`, no `:` tag before it),
`an_offline_run_uses_the_pinned_digest`, `the_env_pin_wins_over_the_manifest_pin`,
`the_manifest_pin_is_used_without_an_env_pin`, `an_unpinned_adapter_keeps_its_tag_reference`,
`image_reference_pins_a_tag_and_keeps_an_image_without_a_tag`.
Unit (`api/tests/test_adapter_registry.py`): `the_manifest_refuses_a_digest_that_is_not_sha256`
(`problems()`), `the_manifest_validator_in_ci_knows_the_same_rule_for_a_digest`
(`validate_manifests.py`, as for `inputs`), `the_adapter_list_shows_the_image_and_no_pin_without_one`
and `the_adapter_list_shows_the_effective_digest_pin`.
Unit (`api/tests/test_settings.py`): `adapter_digests_parse_into_a_map`,
`a_malformed_or_unknown_adapter_digest_entry_is_refused` (missing `=`, short/long digest, upper
case hex, unknown name, `echo`, duplicate — in dev too),
`each_entrypoint_imports_in_a_fresh_interpreter` (`khandaq.settings`, `main`, `migrate`, `worker`
in their own interpreter, so an import cycle cannot hide behind pytest's collection order).
Integration (`api/tests/test_migrations.py`): `test_0020_adds_the_adapter_image_column_an_upgraded_install_lacks`.
Integration (`api/tests/test_target_credentials.py` with a fake CLI):
`a_container_run_records_the_pinned_image_reference_it_was_started_from` (pinned) and
`a_container_run_records_the_tag_reference_when_no_digest_is_pinned` (unpinned).
Integration (`api/tests/test_deployment.py`): `settings_summary` lists pinned and unpinned adapters
with an env pin set; `a_malformed_adapter_digest_is_summarised_not_raised` (reports `invalid: true`
instead of raising).
Security: the existing scope-lock, audit and ledger tests are unchanged and still pass; no route
or request shape changes.

## Out of scope

- Verifying image signatures (cosign/Sigstore) before a run; pinning the forwarder image
  (`KHANDAQ_FORWARDER_IMAGE` is an operator setting and may already carry a digest); pinning the
  images named inside adapter Dockerfiles or contract-test bases.
- Writing digests into `adapters/*/adapter.yaml` from the release workflow — a workflow edit for
  the owner (ADR-0018).
- The rest of sprint 12: SSO/SCIM, multi-node adapter runners, production promotion.
