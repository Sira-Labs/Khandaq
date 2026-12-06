# Spec 038 — Console launcher for offline runs

Sprint 9, story S9-3. Depends on: 007 and 027 (the run launcher and `GET /api/adapters`), 034
(stored content of `model_artifact` and `dataset` targets), 035 and 037 (offline runs and their
declared inputs). Packages: `api/src/khandaq/`, `api/tests/`, `web/src/`, `docs/`.

## Goal

An `art` or `modelscan` run can be started from the console. When this spec is done:

- `GET /api/adapters` says which adapters are offline and which stored contents each is handed.
- The launcher offers an offline adapter only `model_artifact` targets, asks for the dataset
  target when the adapter is handed one, and shows for each such target whether its content is
  stored.
- The pre-flight answers what the run would be told at that moment: with an adapter named, it
  gives the refusal `create_run` would give (the engagement is not active, the adapter cannot
  hold the rate cap, wrong target type, no allow rule naming the digest, no stored content, a
  missing or out-of-scope dataset). It is a snapshot: the run and the worker's claim check again.

Nothing about what a run may reach changes: the run's own checks (specs 035, 037) are untouched
and still decide; the pre-flight only reads.

## User story

As an assessor of a model file I am authorised to examine, I pick the scanner and the model in
the console and see before I start whether the run would be refused and why, instead of
composing the request by hand.

## Interface

- **`GET /api/adapters`**: each entry gains `offline` (bool) and `inputs` (list of `model`,
  `dataset`, in the manifest's order; empty for an adapter that is not offline).
- **`POST /api/engagements/{id}/scope-check`** with `adapter`: the answer is that of
  `runs.run_refusal` alone, the function `create_run` calls (the scope lock, then the adapter
  and its inputs): `allowed: false` with the run's reason if the run would be refused, including
  for an engagement that is not active, with or without a scope.
  Without `adapter` the route is unchanged. It writes nothing and needs no more than
  membership, as before.
- **Console** (`web/src/pages/Engagement.tsx`, "Run a suite"):
  - target list: for an offline adapter the `model_artifact` targets; for a container adapter
    that reaches a network the targets that are not stored content; for the built-in adapter all.
    A stored-content target is labelled with its type, the first 12 hex digits of its digest and
    `content stored` or `no content stored`.
  - a `dataset` select (label "dataset") when the adapter's `inputs` has `dataset`; its value is
    sent as `dataset_target_id` in the parameters of the pre-flight and of the run.
  - a line saying that the run reads the stored content in a container without network.

## Behaviour

1. **The pre-flight and the run give the same refusal.** `scope-check` with an adapter calls the
   function the run calls (`run_refusal`), on the same target and parameters. Invariant: the
   pre-flight never answers `allowed` for a request whose run, started at that moment, would be
   rejected, and it grants nothing: `create_run` and the worker's claim run their checks as
   before, on what is true then.
2. **Choosing an adapter narrows the targets.** A chosen target that the new adapter is not
   offered is cleared, so no pre-flight or run is sent for a pair the API refuses by type.
3. **A dataset is part of what is checked.** While the adapter is handed a dataset and none is
   chosen, no pre-flight is sent and Run is disabled. The dataset chosen is in the parameters of
   both requests, so an approval for one dataset never starts a run on another (the existing
   rule for parameters). An adapter that is handed no dataset never sends `dataset_target_id`.
4. **Missing content is visible, not blocking in the browser.** A target without stored content
   can be chosen; the pre-flight's refusal ("no content is stored …") is shown and Run stays
   disabled. The server decides, not the list. When the targets refresh and the stored state of
   the chosen model or dataset has changed, or the engagement's state has, the pre-flight is
   asked again.
5. **An older API** (no `offline`, no `inputs`) is treated as "not offline, no inputs".

## Acceptance criteria

- [x] `GET /api/adapters` returns `offline` and `inputs`: `art` `[model, dataset]`, `modelscan`
      `[model]`, `garak` and `echo` not offline and `[]`.
- [x] `scope-check` with `modelscan` answers the input refusals (not a `model_artifact`, digest
      named by no rule, no content stored, a dataset named) and `allowed` when the run would be
      queued; with `art` it refuses a missing dataset and one out of scope; without an adapter
      it answers as before; in a draft engagement it answers that the engagement is not active;
      it writes no audit entry and creates no run.
- [x] The launcher offers an offline adapter only `model_artifact` targets and clears a target
      the adapter is not offered.
- [x] An `art` run is started from the console with the chosen dataset in the parameters of the
      pre-flight and the run; without a dataset nothing is sent.
- [x] A `modelscan` run is started from the console without `dataset_target_id`.
- [x] A target without stored content is labelled, and the pre-flight's reason is shown; once
      its content is stored the launcher asks again.

## Test cases

Unit (`web/src/__tests__/offline-launcher.test.tsx`): `offers an offline adapter only model
targets`, `clears a target the adapter is not offered`, `runs art with the chosen dataset,
checked with it`, `sends nothing for art until a dataset is chosen`, `runs modelscan on the
model alone`, `shows that a target has no stored content and why the run is refused`, `asks again once the
content is stored`.
Unit (`api/tests/test_adapter_registry.py`): the adapters route carries `offline` and `inputs`.
Integration (`api/tests/test_offline_runs.py`, Postgres):
`test_the_preflight_gives_a_one_input_run_its_refusal`,
`test_the_preflight_checks_the_dataset_of_a_two_input_run`,
`test_the_preflight_knows_the_engagement_is_not_active`, `test_the_preflight_writes_nothing`.
Security: the pre-flight tests assert, for every refusal, that the run with the same request is
rejected with the same reason (the pre-flight is never more permissive than the lock), and that
the pre-flight leaves no audit entry and no run.

## Out of scope

- Adding `model_artifact` and `dataset` targets and uploading their content in the console
  (today: the API, spec 034): its own story in this sprint.
- `art`'s `samples` and `attacks` in the console: the defaults of spec 035 are used.
- Showing a run's scan coverage in the console: it lives in the run's sealed evidence; a story
  with the report view.
- ModelAudit and the consensus, AI-BOM, the guardrail harness: the next stories of sprint 9.
