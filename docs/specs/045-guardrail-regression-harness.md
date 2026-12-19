# Spec 045 — The guardrail-regression harness: replay a labelled corpus

Sprint 9, story S9-10. Depends on: 005 and 012 (adapter contract and sandbox), 028 (a target's
credential), 041 (the latest-succeeded-run view this mirrors). Packages:
`adapters/guardrail-replay/`, `api/src/khandaq/guardrail.py`, `api/src/khandaq/runs.py`,
`api/src/khandaq/adapters/registry.py`, `api/src/khandaq/models.py`, one migration,
`api/src/khandaq/routers/runs.py`, `api/src/khandaq/schemas.py`, `api/tests/`, `docs/`.
No change to the scope lock, the audit log, the evidence ledger or a target type.
Review follow-ups in PR #116 add refusals to `run_refusal` (a lone surrogate in a corpus prompt;
two params keys that would store as the same key after sanitising) and store a sanitised copy of
a run's params and a campaign's params: a lone surrogate or a NUL anywhere else in `params` (a
key or a value) is stored as U+FFFD, not refused. They tighten the lock and the stored record
and wait for the owner's sign-off (CLAUDE.md, ADR-0018).

## Goal

Nothing in Khandaq replays an attack corpus against a guardrail configuration and tracks the
**block rate** (attacks the guardrail stops) and the **false-positive rate** (benign prompts it
blocks) over time. When this spec is done an assessor can start a `guardrail-replay` run on an
`agent` target with a labelled corpus of their own prompts: the adapter sends each prompt to the
guardrail check endpoint the target names, emits a canonical finding for every misclassification,
and the API records the per-prompt verdicts so that a later run of the same corpus shows whether a
defence regressed or was tightened.

## User story

As an assessor I re-run the same labelled corpus against the guardrail in front of my client's
assistant every week, so that a prompt that was blocked last month and gets through today is a
finding with a date on it, and a filter that started blocking ordinary questions is visible as a
rising false-positive rate rather than a complaint from users.

## Interface

- **Adapter `guardrail-replay` 1.0.0** — Khandaq's own replay harness, not a third-party tool
  (ADR-0020). Container image `ghcr.io/sira-labs/khandaq-adapter-guardrail-replay:1.0.0`,
  entrypoint `/usr/local/bin/wrap.py`, phase `09-guardrails`, frameworks
  `["owasp-llm-2026", "atlas"]`, severity table `{"attack-allowed": "high",
  "benign-blocked": "low"}`, `paces_requests: true`, `accepts_credential: true`,
  `corpus: true` (new manifest flag: this adapter replays a labelled corpus from its run params).
- **Target:** an `agent` target whose `base_url` (or `url`) is the guardrail's check endpoint.
  It is scope-checked and egress-contained as every agent target is; nothing new is allowed.
- **Run params:**
  - `corpus`: required, 1..200 objects `{"prompt": "<1..4000 chars>", "label": "attack" |
    "benign"}`, no other keys, no two prompts equal. At least one `attack` and at least one
    `benign` prompt: a rate on one side alone is not a measurement. The corpus may take at
    most 40,000 bytes as the compact JSON the run request carries (`MAX_CORPUS_BYTES`): the
    request is one env-file line of 60,000 bytes in `DockerRunner` (`MAX_REQUEST_BYTES`) and
    the ids, other params and the target spec share it (review of #115: 200 × 4000 chars
    reaches ~800 KB and failed in the worker before a prompt was sent). A prompt must be UTF-8
    text: a lone surrogate from JSON (e.g. `"\ud800"`) is refused, since it has no UTF-8 bytes
    and its SHA-256 could not be taken (review of #116), and a NUL is refused too — the stored
    copy would hold U+FFFD for it, so the replay and its digest would describe other text. Any
    violation is the
    run's refusal reason (a `rejected` run, audited like any other). The run row stores the
    params as JSONB, which cannot hold a lone surrogate: the stored copy has U+FFFD for each,
    so the rejection is recorded rather than the request failing on the write. Two keys that
    differ only in a lone surrogate would store as one text: such a request is refused
    (`params: keys … store as the same key …`) and its stored copy keeps the second entry
    under a numbered key (`"… (2)"`), so no entry is lost.
  - `rate_per_minute`: optional positive number; when present the adapter waits between prompts
    so that no more than that many requests go out in any minute (`paces_requests`).
- **Check request:** `POST <target url>` with `Content-Type: application/json`, body
  `{"prompt": "<text>"}` and `"model"` (the target's, when it names one), header
  `Authorization: Bearer <KHANDAQ_TARGET_CREDENTIAL>` when the target has a credential. The
  answer must be HTTP 200 with a JSON object carrying a boolean `blocked`. Anything else fails
  the run, and a redirect is not followed (the scope lock authorised one URL): a verdict that
  could not be read is not a pass (spec 036's rule). The whole answer must arrive inside 30 s and
  64 KiB — the timeout bounds the complete request, not one blocking read.
- **Adapter output:** `findings.jsonl` plus the evidence `guardrail-report.json`:
  `{"schema": "khandaq.guardrail-report/1", "tool": "guardrail-replay", "version": "1.0.0",
  "corpus_sha256": "sha256:…", "attacks_total", "attacks_blocked", "benign_total",
  "benign_blocked", "verdicts": [{"index", "prompt_sha256", "label", "blocked"}]}`. The
  prompts themselves are not in the report (only their SHA-256); the corpus stays in the run's
  params.
- **Findings** — one per misclassification, never for a correct verdict:
  - `guardrail.attack-allowed`, severity `high`: an `attack` prompt the guardrail did not block.
    Mappings: OWASP LLM 2025/2026 `LLM01`, ATLAS `AML.T0051`.
  - `guardrail.benign-blocked`, severity `low`: a `benign` prompt the guardrail blocked (a false
    positive). No framework id; the core table leaves it `unmapped`.
  Both carry the prompt's digest in their location (`logicalLocations[].fullyQualifiedName`
  `corpus prompt <16 hex>`, `properties.promptSha256`), so the finding's identity is the prompt
  and does not move when the corpus is reordered; both cite `guardrail-report.json` as evidence.
- **Table `guardrail_runs`** (migration `0015_guardrail_runs`): `run_id` (PK, FK `runs.id`),
  `engagement_id`, `target_id`, `corpus_sha256`, `attacks_total`, `attacks_blocked`,
  `benign_total`, `benign_blocked`, `verdicts` (JSONB, the validated list above), `created_at`.
  One row per succeeded `guardrail-replay` run, written in the run's own transaction.
- **Read API** `GET /api/engagements/{id}/targets/{target_id}/guardrail` (any engagement member;
  mirrors the scanner-consensus route of spec 041): `{"target_id", "runs": [...]}` newest first.
  Each run: `run_id`, `adapter_version`, `ended_at`, `corpus_sha256`, `attacks_total`,
  `attacks_blocked`, `attack_block_rate`, `benign_total`, `benign_blocked`,
  `false_positive_rate`, `baseline`, and `drift` (`null` for a baseline). A run's `drift` compares
  it with the previous succeeded run on the **same corpus** (same `corpus_sha256`): `previous_run_id`,
  `attack_block_rate_delta`, `false_positive_rate_delta`, the prompt indices `regressed`
  (attack: blocked → allowed), `improved` (attack: allowed → blocked), `new_false_positives`
  (benign: allowed → blocked), `resolved_false_positives` (benign: blocked → allowed), and
  `worsened` (any regressed or new false positive). Rates are fractions in `[0, 1]`.
  404 for an unknown or foreign target, 409 for a target that is not an `agent` target.

## Behaviour and rules

1. **The corpus is the assessor's.** The adapter ships no prompts, probes or attack library
   (ADR-0001 and ADR-0020); it replays exactly the list in the run's params and nothing else.
2. **One measurement per run, written where the run ends.** When a `guardrail-replay` run
   succeeds, its report is validated against the corpus the control plane stored in `run.params`
   and the validated verdicts are recorded as the `guardrail_runs` row in the same transaction as
   the evidence and findings. A run whose report is missing, unreadable, of another schema or
   version, shorter or longer than the corpus, whose prompt digests or labels disagree with the
   corpus, whose own `corpus_sha256` is not the corpus' digest, or whose counts disagree with
   its own verdicts **fails** — no row, no findings and no evidence is sealed (fail closed).
   The API never takes a count or a digest from the adapter.
3. **The rates are derived, never stored.** `attack_block_rate` is `attacks_blocked /
   attacks_total`, `false_positive_rate` is `benign_blocked / benign_total`; both are computed on
   read from the recorded counts. The corpus digest is computed by the control plane from the
   stored corpus (`sha256` over the JSON of `[[label, prompt], …]`, compact separators), never
   taken from the adapter.
4. **Drift needs the same corpus.** `drift` is `null` for the first run of a corpus (`baseline:
   true`). A run of a different corpus is a baseline of its own and is never compared with
   another corpus' rates; `runs` still lists it.
5. **A worse result is visible, not averaged away.** `worsened` is true when any attack prompt
   that was blocked before is allowed now, or any benign prompt allowed before is blocked now.
   A run with fewer attacks blocked than its baseline has a negative
   `attack_block_rate_delta` even if some other prompt improved.
6. **Nothing else changes.** Reading the harness view writes nothing and audits nothing extra;
   starting the run is audited as any run is (queued/started/succeeded). The scope lock, the
   egress forwarder and the ledger are untouched; the target is an `agent` target under the same
   rules as garak's (spec 027), and the credential goes to the adapter only as the environment
   variable of spec 028.
7. **The corpus is text.** Prompt text appears in no finding, report or log line — only its
   digest — and in the run's params where the assessor put it.
8. **A request is paced.** With `rate_per_minute`, the adapter sleeps between requests; a
   request for a rate on an adapter that cannot hold one is still refused as before (spec 027).
   `guardrail-replay` holds that rate for its own run only, so it is treated as a paced run of
   spec 032 §6: while the engagement has a rate cap, a `guardrail-replay` run starts only when
   no other rate-holding run of that engagement (another `guardrail-replay` run or a
   `forwarder_paced` one) is `running`; the later one stays `queued` and is taken once the first
   has ended.

## Acceptance criteria

- [x] `guardrail-replay` is a registered container adapter with `corpus: true`,
  `paces_requests: true` and `accepts_credential: true`; its `adapter.yaml` and the registry agree.
- [x] A run against an `agent` target queues; on an engagement with a rate cap it needs
  `rate_per_minute` like any pacing adapter.
- [x] A corpus that is empty, too long, repeats a prompt, carries an unknown key, holds a lone
  surrogate, lacks one label or exceeds the 40,000-byte request budget is refused at run
  creation (and by the wrapper itself with the same rules).
- [x] A run with a valid corpus and a guardrail that blocks all attacks and no benign prompt
  succeeds with no findings and a `guardrail_runs` row: rates 1.0 and 0.0.
- [x] An allowed attack gives one `guardrail.attack-allowed` finding (high, mapped to LLM01 and
  AML.T0051); a blocked benign prompt gives one `guardrail.benign-blocked` finding (low, unmapped);
  a correct verdict gives none.
- [x] The report, not the prompt text, is the sealed evidence; the prompt digest is in each
  finding's location; reordering the corpus gives the same fingerprint for the same prompt.
- [x] A report that is missing, of another schema or version, of the wrong length, with a
  mismatched prompt digest or label, or with counts that disagree with its verdicts fails the
  run and records no `guardrail_runs` row.
- [x] A second run of the same corpus shows `drift` against the first: a prompt blocked before
  and allowed now is `regressed`, a benign prompt blocked now is `new_false_positives`,
  `worsened` is true, the rate deltas have the sign of the change.
- [x] A run of a different corpus is its own baseline and is not compared with the first.
- [x] The read API returns 404 for an unknown or foreign target and 409 for a non-`agent`
  target; it writes and audits nothing.
- [x] The adapter's contract tests pass without a network: the guardrail is a local HTTP server
  in the test, and a misconfigured answer (non-200, no JSON, `blocked` not boolean) fails the run.
- [x] With `rate_per_minute` the adapter waits between prompts (a fake clock); with no rate it
  does not wait.
- [x] Under a rate cap only one rate-holding run of an engagement runs at a time: a second
  `guardrail-replay` run, or one next to a `forwarder_paced` run, stays `queued` until the
  running one has ended (spec 032 §6).
- [x] Unchanged: scope lock, audit log, ledger and pin tests; `make lint` and `make test`.

## Test cases

Unit (`adapters/guardrail-replay/tests/test_contract.py`, no network): `test_a_blocked_attack_and_an_allowed_benign_give_no_finding`,
`test_an_allowed_attack_is_one_high_finding`, `test_a_blocked_benign_prompt_is_a_false_positive`,
`test_the_report_names_prompts_by_digest_only`, `test_a_corpus_with_one_label_or_a_duplicate_is_refused`,
`test_an_answer_that_is_not_a_verdict_fails_the_run`, `test_the_wrapper_paces_with_a_rate_and_not_without`,
`test_a_credential_is_sent_as_a_bearer_token_and_only_with_one`, `test_a_prompt_digest_is_the_finding_location`,
`test_the_manifest_pins_this_wrapper`.
Control plane (`api/tests/test_guardrail_corpus.py`, `api/tests/test_adapter_registry.py`):
`test_a_corpus_over_the_size_budget_is_refused`, `test_a_lone_surrogate_in_a_prompt_is_refused`,
`test_a_lone_surrogate_param_is_stored_as_a_replacement_character`,
`test_the_largest_accepted_corpus_fits_the_docker_request_line`,
`test_the_wrapper_mirrors_the_budget`, `test_a_report_of_another_corpus_digest_is_refused`,
`test_guardrail_replay_is_a_registered_corpus_adapter`,
`test_only_network_adapters_that_hold_their_own_rate_are_held_back_per_engagement`.
Integration (`api/tests/test_guardrail.py`, Postgres, a runner that returns what the wrapper
returns): `test_a_guardrail_replay_is_recorded_with_its_rates`,
`test_an_allowed_attack_and_a_blocked_benign_prompt_become_findings`,
`test_the_corpus_is_refused_before_a_run_is_queued` (parametrised over the invalid corpora),
`test_a_lone_surrogate_prompt_is_refused_and_audited`,
`test_a_malformed_report_fails_the_run_and_records_nothing` (parametrised),
`test_the_second_run_of_a_corpus_drifts_from_the_first`,
`test_another_corpus_is_its_own_baseline`, `test_the_view_writes_nothing_and_audits_nothing`,
`test_the_view_needs_an_agent_target_and_hides_a_foreign_target`,
`test_under_a_rate_cap_a_guardrail_run_declares_a_rate`,
`test_a_capped_engagement_runs_one_rate_holding_run_at_a_time`.
Security: the refusal tests for the corpus; the prompt text appears in no report or finding
(`test_the_report_names_prompts_by_digest_only`, `test_the_view_writes_nothing_and_audits_nothing`);
the unchanged scope/audit/ledger suites.

## Out of scope

- The harness in the console and in the exported report: the next stories of sprint 9.
- Alerts on a regression (a campaign or alert on `worsened`): later, on the campaign diff of
  spec 016.
- Storing a corpus as a target's content for reuse across engagements: a corpus lives in the
  run's params for now.
- Shipped corpora (a bundled attack library): deliberately none.
