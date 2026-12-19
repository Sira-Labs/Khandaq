# Spec 048 — Alerts on a worsened guardrail replay

Sprint 9, story S9-13. Depends on: 017 and 022 (the alert outbox and its webhook and email
channels), 045 (the guardrail-regression harness: the recorded replay and its drift), 046 and 047
(the console view and the report section the alert links beside). Packages:
`api/src/khandaq/alerts.py`, `api/src/khandaq/guardrail.py`, `api/src/khandaq/models.py`,
`api/src/khandaq/routers/alerts.py`, one migration, `api/tests/`, `docs/`. No change to the
adapter, the scope lock, the evidence ledger or the report.

## Goal

Spec 045 records every `guardrail-replay` run and shows the drift against the previous run of the
same corpus; spec 047 puts that in the exported report. Both are read when someone opens the
console or the report. When this spec is done the same `worsened` answer (an attack prompt the
guardrail blocked before and allows now, or a benign prompt it now blocks) is sent where the
campaign alerts of spec 017 already go: the deployment's signed webhook and, when configured,
email. An assessor who runs the corpus on a schedule hears about a regression without watching
the console.

## User story

As an engagement owner I get a message in our team channel when last week's guardrail replay got
worse than the one before it — which prompt indices slipped through and how the rates moved —
with a link to the engagement. I do not want a message for every replay, only for a worse one.

## Interface

- **Table `alert_outbox`** (migration `0016_guardrail_alert`):
  - `campaign_id` and `diff_id` become nullable; the campaign alert of spec 017 is unchanged and
    still sets both.
  - New `guardrail_run_id` (FK `guardrail_runs.run_id`, nullable, unique per `channel`:
    `uq_alert_outbox_guardrail_channel`). One row per channel per worsened guardrail replay.
  - Check `ck_alert_outbox_source`: exactly one of `diff_id` and `guardrail_run_id` is set
    (`(diff_id IS NOT NULL)::int + (guardrail_run_id IS NOT NULL)::int = 1`); `ck_alert_outbox_campaign_pair`:
    `diff_id` is set when and only when `campaign_id` is (`(diff_id IS NULL) = (campaign_id IS NULL)`).
  - Existing rows are campaign rows and are unchanged.
- **Queue.** In `guardrail.record`, after the replay's report is validated and its
  `guardrail_runs` row is added, the drift against the previous succeeded run of the same corpus
  on the same target is computed exactly as `GET …/targets/{id}/guardrail` computes it
  (`drift_between`). When `worsened` is true and alerts are on (spec 017 §1, spec 022 §1), one
  `alert_outbox` row per enabled channel is added with `state = pending`, `next_attempt_at = now`
  and `alert.queued` is recorded — in the run's own transaction, so a run that fails afterwards
  (for instance while sealing evidence) queues nothing, and a crash cannot lose an alert for a
  run that was recorded.
- **Payload** (`khandaq.alert/1`, `kind: "guardrail.worsened"`):
  ```json
  {
    "schema": "khandaq.alert/1",
    "kind": "guardrail.worsened",
    "engagement": {"id": "eng_…", "name": "…"},
    "target": {"id": "tgt_…"},
    "run_id": "run_…",
    "guardrail_run_id": "run_…",
    "previous_run_id": "run_…",
    "corpus_sha256": "sha256:…",
    "counts": {"attacks_total": 10, "attacks_blocked": 8, "benign_total": 20,
               "benign_blocked": 1, "attack_block_rate": 0.8, "false_positive_rate": 0.05},
    "drift": {"attack_block_rate_delta": -0.1, "false_positive_rate_delta": 0.05,
              "regressed": [3], "improved": [], "new_false_positives": [17],
              "resolved_false_positives": [], "worsened": true},
    "url": "KHANDAQ_PUBLIC_URL/eng/<engagement id>"
  }
  ```
  It carries counts, rates, the corpus digest and prompt **indices** only — never prompt text
  (spec 045 §7), evidence or the target's URL or credential. The rates and the drift are the
  numbers of spec 045, not recomputed from the report.
- **Headers.** As spec 017 §"Headers", except `X-Khandaq-Event` is the payload's `kind`:
  `campaign.worsened` for a campaign alert (unchanged) and `guardrail.worsened` for this one.
  `X-Khandaq-Delivery` and the HMAC `X-Khandaq-Signature` are as before.
- **Email** (spec 022), for a `guardrail.worsened` alert:
  - Subject: `[Khandaq] <engagement> guardrail got worse: <n> regressed, <m> new false positives`
    (the engagement name is put on one line as in spec 022 §3).
  - Body: the engagement, the target id, the shortened corpus digest, attacks blocked and benign
    prompts blocked with their rates, the regressed and new-false-positive prompt indices
    (`#<index>`), the link, and the authorised-use line. No prompt text.
- **API.** `GET /api/engagements/{id}/alerts` (spec 017) lists both kinds; `campaign_id` and
  `diff_id` are now nullable in the response and `guardrail_run_id` is added. The role rules
  (owner, operator, analyst; viewer 403) are unchanged.
- **Audit.** `alert.queued` for a guardrail alert names `alert_id`, `channel`,
  `guardrail_run_id` and `run_id`; `alert.sent` and `alert.failed` are as before.
- **Delivery** is spec 017 §2 and spec 022 §2 unchanged: the same worker loop, backoff, maximum
  attempts, channels and per-row commit.

## Behaviour and rules

1. **Only a worse replay alerts.** The first run of a corpus (`baseline`), a replay of another
   corpus, a run with the same verdicts and a run that only improved queue nothing. The decision
   is `drift.worsened` from `drift_between`, the same answer the read route and the report show.
2. **One alert per channel per replay.** The unique constraint `(guardrail_run_id, channel)`
   makes a duplicate row impossible; recording the same run twice adds no second alert.
3. **Same transaction as the record.** The alert exists exactly when the `guardrail_runs` row
   does: a run whose report is refused or that fails while sealing leaves neither.
4. **Off means off.** With no channel configured (spec 017 §1, §3) nothing is queued and nothing
   is sent; pending rows wait for the worker and their channel as before.
5. **Indices, not prompts.** Prompt text is in no payload, no email and no audit detail.
6. **Nothing else changes.** The scope lock, the egress forwarder, the evidence ledger, the
   report, the run lifecycle and the campaign alerts' payload are untouched. Reading the alerts
   route writes and audits nothing.

## Acceptance criteria

- [x] A worsened guardrail replay with alerts on queues exactly one outbox row per enabled
      channel with the documented payload (counts, rates, drift, indices; no prompt text) and
      `alert.queued`; the row has `guardrail_run_id` set and `campaign_id`/`diff_id` null.
- [x] A baseline replay, an unchanged replay, an improved replay and another corpus's replay
      queue nothing; with alerts off a worsened replay queues nothing.
- [x] A failed guardrail replay after a baseline (a refused report) queues nothing.
- [x] The worker delivers a guardrail alert with `X-Khandaq-Event: guardrail.worsened`, the
      delivery id and a verifiable HMAC; 2xx → `sent` and `alert.sent`.
- [x] The email of a guardrail alert carries the documented subject and counts/indices and no
      prompt text.
- [x] `GET /api/engagements/{id}/alerts` lists a guardrail alert with `guardrail_run_id` and null
      `campaign_id`/`diff_id`; a campaign alert keeps its payload and header event.
- [x] The schema constraint rejects a row with both a diff and a guardrail run, a row with
      neither, and a second row for the same guardrail run and channel; downgrading past 0016
      refuses while a guardrail alert row exists.
- [x] Unchanged: campaign alerts, scope lock, audit log, ledger and pin; `make lint` and
      `make test`.

## Test cases

Unit / integration (`api/tests/test_guardrail.py`, Postgres, the runner of spec 045):
`test_a_worsened_guardrail_replay_queues_one_alert_without_prompt_text`,
`test_a_baseline_or_better_replay_queues_nothing`,
`test_guardrail_alerts_off_queue_nothing`,
`test_a_failed_replay_queues_no_alert`,
`test_a_guardrail_alert_is_delivered_with_its_kind`,
`test_a_guardrail_alert_email_names_no_prompt`,
`test_the_alerts_route_lists_a_guardrail_alert`.
Migration (`api/tests/test_migrations.py`): `test_0016_allows_a_guardrail_alert_and_keeps_the_campaign_alerts`.
Schema (`api/tests/test_schema.py`): the revision moves to `0016_guardrail_alert`.

## Out of scope

- A stored (reusable) corpus and a corpus entry in the console (the other "not done" items of
  spec 045/047).
- Alerts on report verification failures or ledger breaks, and per-engagement routing.
- A console page for alerts (the API route is the surface).
