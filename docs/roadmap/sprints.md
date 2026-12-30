# Sprint plan — scope sprints with a rolling forecast

*Planned 2026-10-02. A sprint is a unit of scope, not a calendar week: it starts when the previous
sprint's last PR merges, its stories are ordered by priority, and its dates are recorded when they
happen. One branch per sprint (`sprint/NN-topic`), one PR per spec, CodeRabbit review, merge by the
owner, release from `main` deploys to CapRover staging (ADR-0010).*

*Working agreement since 2026-11-14 (ADR-0018): unattended nightly runs take one story each in
priority order, implement without waiting for plan approval, and merge their own PRs once CI is
green and review threads are resolved. Anything only the owner can give is an `Owner:` line in
`TASKS.md`, never a stall. The authorised-use rules in `CLAUDE.md` are unchanged.*

Definition of done for every story: tests (Rust unit/property, pytest, adapter contract-test, or
vitest), lint clean, docs touched (relevant `docs/`, README, `deploy/README.md`), the
authorised-use invariants preserved with their tests, and — for user-facing stories — a screenshot or
CLI transcript in the PR. Every story gets a spec in `docs/specs/` (copy `000-template.md`) before code.
Priorities: **M** must (sprint fails without it), **S** should, **C** could.

## Status (2026-12-16)

**R1 (the spine) is done; R2 (coverage) is advanced.** Specs 001–027 are implemented (sprints 1–6);
see `TASKS.md` for the per-spec decision log and `docs/roadmap/handover.md` for a full orientation.
A full authorised engagement works end to end — scope → run → deduped, framework-mapped findings →
sealed, verifiable evidence → exported report → scheduled campaigns with regression alerts — behind
real OIDC on CapRover staging.

Adapters: `garak` runs its real tool in the spec-012 sandbox (spec 027, e2e-verified 2026-10-08).
`mcp-scanner` runs its real tool in the sandbox too (spec 031, e2e-verified 2026-11-14), and target
credentials are in (spec 028, ADR-0019). `pyrit` and `promptfoo` have parsers, fixtures and passing
contract tests, but their sandbox-execution wrappers are **not written**: specs 029 and 030 are
blocked for the owner (`TASKS.md`, `handover.md` §6). Sprint 8: the pacing forwarder (spec 032) is
implemented; `art` has its adapter (spec 033: parser, pinned image, recorded fixture), and the
content of `model_artifact` and `dataset` targets can be uploaded and is stored only when it
matches the target's digest (spec 034). `art` is registered and runs on that content in a sandbox
without any network (spec 035); the image has not yet been run in a real container (no Docker in
the nightly sandbox). Sprint 9 has begun: `modelscan` has its adapter (spec 036: wrapper, pinned
image, reports recorded from the real tool) and is registered: an offline adapter declares the
stored contents it is handed, and `modelscan` runs on the model alone (spec 037). Like `art`, its
image has not yet been run in a real container. Both can be started from the console: the
launcher offers an offline adapter its model targets and asks for the dataset, and the pre-flight
gives the run's own refusals (spec 038); the owner adds such targets by digest and uploads their
content in the console (spec 039). `modelaudit` is the second scanner for the same stored model,
registered under the same rules (spec 040). A read-only view compares the two scanners' latest
runs on a model: what both report, what only one does (spec 041), shown in the console per model
(spec 042) and carried by the exported report (spec 043). The engagement's AI-BOM is a CycloneDX
1.7 JSON export built from the stored targets, runs and findings (spec 044). The
guardrail-regression harness is in: a `guardrail-replay` run replays the assessor's labelled
corpus against the guardrail check endpoint of an `agent` target, records what each prompt got
(`guardrail_runs`, spec 045) and the API shows the block rate, the false-positive rate and the
drift against the previous run of the same corpus. The console shows that view per `agent`
target since spec 046 and the exported report carries the harness for every `agent` target
(spec 047). A replay that got worse than the previous one of the same corpus queues the same
alerts as a worsened campaign diff, on the webhook and by email (spec 048). Sprint 10 has begun:
an OpenTelemetry GenAI or Langfuse trace export is imported into an engagement and read as an
incident timeline beside its findings (spec 049, API), and since spec 050 the console shows the
traces, a trace's spans and the timeline on the engagement page. Since spec 052 the console also
imports an export itself — pasted or as a chosen JSON file — for an engagement owner or
operator, showing the counts the API answered. Since spec 053 an engagement member records a
finding's **runtime detection**: a canonical finding linked to one span of the imported traces,
listed per engagement or per finding and removable again (API). Since spec 054 the console shows
those detections beside the traces — the list newest first, a finding filter, the record form
and Remove for an owner or operator — and a finding's detections in its drawer.

## R1 — the spine

### Sprint 1 — foundation: schema, engagement, scope lock
| Story | Spec | Pri |
|---|---|---|
| S1-1 Persistence schema + migrations + `/api/version` | 001 | M |
| S1-2 Engagements, scope lock, audit log (auth stubbed) | 002 | M |
| S1-3 Repo plumbing: Makefile, uv/cargo/pnpm skeletons, CI green | — | M |

Exit: an engagement can be created, scoped, activated; the scope lock rejects out-of-scope requests with
audited reasons; CI is green across core/api/web stubs.

### Sprint 2 — the data spine: core + ledger
| Story | Spec | Pri |
|---|---|---|
| S2-1 Canonical finding, fingerprint, dedup, severity, mapping (Rust core + wheel) | 003 | M |
| S2-2 Append-only hash-chained evidence ledger | 004 | M |
| S2-3 Seed framework mapping tables for the R1 adapters' rules | 003, 020 | S |

Exit: findings from mixed sources dedup deterministically, map to frameworks, and seal into a verifiable
ledger; the `khandaq-core` CLI can validate/normalise/verify offline.

### Sprint 3 — orchestration: adapters run
| Story | Spec | Pri |
|---|---|---|
| S3-1 Adapter contract + adapter host + run execution (egress-contained) | 005 | M |
| S3-2 garak adapter + contract test | 006 | M |
| S3-3 Bundled intentionally-vulnerable local target | 007 (shared) | S |

Exit: an authorised run launches an isolated garak against the bundled target, normalises + seals its
findings, and the egress negative test passes; out-of-scope runs are refused.

### Sprint 4 — console + more adapters + first report
| Story | Spec | Pri |
|---|---|---|
| S4-1 Web console: engagements, run launcher (scope pre-flight), findings inbox | 007 | M |
| S4-2 PyRIT adapter + contract test | 009 (to write) | M |
| S4-3 promptfoo adapter + contract test | 010 (to write) | S |
| S4-4 OIDC (Keycloak) BFF + real roles, replacing the auth stub | 008 (to write) | M |
| S4-5 First management + technical report (pins ledger root; Navigator export) | 011 (to write) | M |
| S4-6 Adapter execution: egress-contained containers on the worker (closes the R1 exit gap) | 012 | M |
| S4-7 Report re-verification against the pinned ledger root (spec 004 follow-up) | 013 | S |
| S4-8 Evidence encrypted at rest in the object store, downloadable by role (ADR-0006/0016) | 014 | M |
| S4-9 Console: run states with polling, evidence download, report export + verify | 015 | S |

Exit (**R1 done**): a full engagement — scope → run garak/PyRIT/promptfoo against the bundled target →
deduped findings inbox → sealed evidence → exported report — works end to end, behind real OIDC, deployed
to CapRover staging.

## R2 — coverage (forecast; specs written at sprint start)

| Sprint | Focus | Specs (to write) |
|---|---|---|
| 5 | Campaigns: scheduler, baseline, diff (new/resolved/regressed), alerts (webhook + email); console, tokens + smoke test, mapping tables + overlay, deployment status (API + console) | 016–024 (written) |
| 6 | Cisco mcp-scanner adapter (phase 07) + agent target type; console setup; garak runs in the sandbox | 025–027 (done; the scope lock already had the `mcp_server` and `agent` types) |
| 7 | Per-run target credentials (028, done); then finish adapter execution: PyRIT, promptfoo, mcp-scanner run their real tools in the spec-012 sandbox (spec-027 pattern) | 028, 031 (done); 029, 030 (blocked for the owner) |
| 8 | A pacing forwarder for garak (lets capped engagements run it); ART adapter (phase 05) + model_artifact/dataset target types | 032–035 (032: pacing forwarder, done; 034: artefact intake; 035: ART runs on the content, offline) |
| 9 | Supply chain: ModelAudit/ModelScan consensus + AI-BOM (phase 08); guardrail-regression harness (phase 09) | 036 (ModelScan adapter, done); 037 (ModelScan runs: offline runs with one input, done); 038 (console launcher for offline runs, done); 039 (stored-content targets and upload in the console, done); 040 (ModelAudit adapter, registered, done); 041 (scanner consensus view in the API, done); 042 (that view in the console, done); 043 (that view in the exported report, done); 044 (the engagement's AI-BOM as CycloneDX 1.7 JSON, done); 045 (guardrail-regression harness, done); 046 (the harness in the console, in review); 047 (the harness in the exported report, done) |

(Forecast numbers shifted by one on 2026-10-03: spec 012 closes R1's execution gap; and by one
again the same day: spec 013 wires the pinned ledger root into report re-verification, spec 014
stores evidence encrypted in the object store, and spec 015 is the console catch-up. Sprint 5 then
took 016–024: campaigns, alerts, the campaigns console, the tokens page and smoke test, S2-3's
mapping tables (020), their deployment overlay (021), email alerts (022) and deployment status
(023, console 024); later sprints shift accordingly.)

Exit (**R2 done**): continuous monitoring with regression alerts; coverage across phases 03–09.

## R3 — forensics & platform (forecast)

| Sprint | Focus |
|---|---|
| 10 | IR/forensics: OTel GenAI / Langfuse trace import → incident timelines (phase 10) |
| 11 | Findings → detections; full framework/Navigator exports (✅ spec 051: framework-filtered reports and the framework coverage export, JSON and CSV; ✅ spec 053: findings → detections — a finding linked to an imported span, API; ✅ spec 054: the detections in the console — list, finding filter, record form and Remove, and a finding's detections in its drawer) |
| 12 | SSO/SCIM, API-token hardening, multi-node adapter runners, production promotion (✅ spec 055: API tokens expire — every token carries `expires_at` (default 90 days, `KHANDAQ_API_TOKEN_TTL_DAYS`), `POST /api/auth/tokens` takes `ttl_days` 1–365, an expired token is refused 401 like a revoked one, migration 0019 backfills existing tokens with `created_at` + 90 days; ✅ spec 056: the console's Tokens page shows each token's expiry and takes a lifetime for a new one; ✅ spec 057: the findings inbox groups by probe family — a rule id up to its second `.`/`:` boundary — with each family's count and severities, worst family first, the flat list still the default; ✅ spec 059: the operator guide — `docs/guides/operator-guide.md`, roles, the engagement routine, platform day-2, troubleshooting and the known gaps; ✅ spec 060: finding triage in the API — an analyst or owner sets a canonical finding's status, audited with before and after, and the inbox filters by status; ✅ spec 061: finding triage in the console — the inbox shows and filters by status, the drawer sets it for an owner or analyst of an open engagement; ✅ spec 062: engagement members in the API — an owner adds a signed-in user by email, changes a role and removes a member, audited, and an engagement keeps an owner; ✅ spec 063: the members in the console — the engagement page lists them, and an owner adds, re-roles and removes there) |

### Sprint 10 — forensics (phase 10)
| Story | Spec | Pri |
|---|---|---|
| S10-1 Trace import (OTel GenAI and Langfuse) and the incident timeline (API) | 049 | M |
| S10-2 The traces and the incident timeline in the console | 050 | S |

Exit: the trace export of an incident is imported into an engagement and its spans line up with
the engagement's findings in time order, without any prompt text stored.

## Actuals and forecast

Recorded at the end of each sprint: fill in the merge dates and re-forecast the next three from the last
three. The family's measured pace (Thawr, Tabayyun) is roughly one spec per session; Khandaq's Rust core
+ Python API + containerised adapters make sprints 2–3 heavier than a typical Tabayyun sprint, so the
forecast plans conservatively.

| Sprint | Planned | Actual (merge dates) | Notes |
|---|---|---|---|
| 1 | — | _tbd_ | |
| 2 | — | _tbd_ | |
| 3 | — | _tbd_ | |
| 4 | — | _tbd_ | |
