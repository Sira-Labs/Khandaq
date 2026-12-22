# Spec 059 — Operator guide

Sprint 12, story S12-5 (the platform item offered in `handover.md` §7: "An operator guide").
Depends on: nothing new — it documents the behaviour of the merged specs 001–057 on `main`.
Packages: `docs/`, `README.md`, `deploy/README.md`. No code, schema or workflow change.

## Goal

A running Khandaq instance can be operated from one document: who may do what, the engagement
routine (draft → scope → activate → runs → findings → evidence, reports, campaigns → close), the
platform operator's day-2 work (health, deploy and upgrade, database logins, key rotation, backups,
sign-in and tokens) and a troubleshooting table — with the current gaps named so nobody hunts for a
button that does not exist. Deployment (standing an instance up) stays in `deploy/README.md` and
`deploy/caprover.md`; the guide links to them instead of repeating them.

## User story

As an operator of a Khandaq instance — the platform operator who holds the keys and redeploys, or
the engagement operator who runs a test — I read one guide that tells me the role I need for an
action, the API route or console page for it, what happens to scope, audit and evidence, and what
to check when it does not work, so that I neither bypass the authorised-use controls nor guess
where a capability lives.

## Interface

- **`docs/guides/operator-guide.md`** (new): sections 0–5 — roles; the engagement routine; platform
  operator day-2; troubleshooting; known gaps.
- **`README.md`**: a link to the guide from the Status section (one sentence) — the guide is how
  an operator finds the day-2 material.
- **`deploy/README.md`**: a link to the guide in the opening paragraph ("once it is up, see …").
- **`TASKS.md`**: the S12-5 entry with the decisions recorded.
- **`docs/roadmap/sprints.md`**: S12 row and the R3 table name spec 059.
- **`docs/roadmap/handover.md`** §7: "An operator guide" marked done as spec 059.

## Behaviour

1. Every route, setting, role, default and error string named in the guide is one that exists in
   the code on `main` (api routes in `api/src/khandaq/routers/`, settings in
   `api/src/khandaq/settings.py`, roles in `api/src/khandaq/deps.py::effective_role`, exit codes of
   `khandaq-core ledger-verify` in spec 013). Where the code has a gap, the guide says so:
   - no HTTP route adds an engagement member or sets an org role (the creator is `owner`, org
     admins act as `owner`, and the guide gives the owner-login SQL);
   - a finding has a `status` (default `open`) but nothing changes it — no triage action;
   - only `docker-socket` adapter execution is wired (`adapter_runtime` is reported only).
2. Access rules stated once and correctly: org roles `admin` / `member` / `read_only`; engagement
   roles `owner` / `operator` / `analyst` / `viewer`; an org admin is `owner` everywhere, a
   `read_only` user is capped at `viewer`, no membership means 403, no cross-engagement access;
   evidence content is `owner`/`operator`/`analyst` only; `GET /api/deployment` is org admins.
3. The engagement routine names, in order, the console page and the API call for: create the
   engagement, add targets (five types; digest-named content and its upload), write scope and RoE
   (`allow`/`deny`/`roe`), scope-check, target credentials (behind `KHANDAQ_CREDENTIAL_KEY`),
   activate (`authorisation_ref`; scope locks), run a suite (`rejected` vs `failed`), findings
   (severity filter, probe-family grouping, no edit), the ledger and evidence download, reports
   (JSON/HTML pin and `report.exported`, Navigator, framework exports, `report/verify`,
   `khandaq-core ledger-verify`), campaigns and alerts, the further evidence types (scanner
   consensus, guardrail replay, traces, detections, AI-BOM) and close (campaigns off, credentials
   deleted, read-only).
4. Platform day-2: `/api/health`, `/api/version` (`schema_revision`), `/api/deployment` (workers,
   heartbeat 30 s, alive = 2 min), redeploy with `sha-…` tags, migration on api boot, the smoke
   test `deploy/smoke.py`, `khandaq_app` vs owner logins, the key table (`KHANDAQ_SESSION_SECRET`,
   `KHANDAQ_EVIDENCE_KEY` + `…_PREVIOUS_KEYS`, `KHANDAQ_CREDENTIAL_KEY` + `…_PREVIOUS_KEYS`,
   object-store keys) with rotation and loss consequences, backups (Postgres, evidence bucket,
   evidence key; restore drills on production only), sign-in (`KHANDAQ_ADMIN_EMAIL`,
   `KHANDAQ_ALLOWED_EMAILS`, account re-creation → unlink SQL) and API tokens (ttl 1–365, default
   90, revoke).
5. Troubleshooting covers: `Invalid parameter: redirect_uri`, identity provider unreachable
   (discovery / token exchange / signing keys), `auth.denied`, no worker alive, run `rejected`,
   run `failed`, 429 on artefact upload or trace import, 502 after a deploy, report verify
   `ok: false`.
6. No secret value, no personal data and no target hostname appears in the guide; the SQL shows
   placeholders only.

## Acceptance criteria

- [x] `docs/guides/operator-guide.md` exists with sections 1–5 (roles, engagement routine,
      platform day-2, troubleshooting, known gaps).
- [x] Role table matches `deps.effective_role` and the `require_engagement_role(...)` calls of the
      routers (`owner`, `operator`, `analyst`, `viewer`, org `admin`/`member`/`read_only`).
- [x] Every route named in the guide exists: `GET /api/health`, `GET /api/version`,
      `GET /api/deployment`, `GET /api/adapters`, `GET /api/auth/me`, `POST/GET/DELETE
      /api/auth/tokens`, `POST/GET /api/engagements`, `…/targets`, `…/scope`, `…/scope-check`,
      `…/activate`, `…/close`, `…/audit`, `…/runs`, `…/findings`, `…/ledger`, `…/ledger/verify`,
      `…/evidence/{id}/content`, `…/report`, `…/report.html`, `…/report/verify`,
      `…/report/navigator`, `…/report/frameworks`, `…/report/frameworks.csv`, `…/campaigns`,
      `…/campaigns/{id}`, `…/campaigns/{id}/diffs`, `…/campaigns/{id}/runs`, `…/alerts`,
      `…/traces/import`, `…/detections`, `…/bom`, `…/targets/{tid}/credential`,
      `…/targets/{tid}/artefact`, `…/targets/{tid}/scanner-consensus`, `…/guardrail`.
- [x] Every setting named in the guide exists in `api/src/khandaq/settings.py` or
      `deploy/.env.example` (all `KHANDAQ_*` names in the guide except `KHANDAQ_TOKEN`, which is
      `deploy/smoke.py`'s own variable: `KHANDAQ_ADMIN_EMAIL`, `KHANDAQ_ALLOWED_EMAILS`,
      `KHANDAQ_SESSION_SECRET`, `KHANDAQ_EVIDENCE_KEY`, `KHANDAQ_EVIDENCE_PREVIOUS_KEYS`,
      `KHANDAQ_CREDENTIAL_KEY`, `KHANDAQ_CREDENTIAL_PREVIOUS_KEYS`, `KHANDAQ_OBJECT_STORE_*`,
      `KHANDAQ_ARTEFACT_MAX_MB`, `KHANDAQ_ARTEFACT_MAX_UPLOADS`, `KHANDAQ_TRACE_MAX_IMPORTS`,
      `KHANDAQ_CAMPAIGN_MIN_INTERVAL_MINUTES`, `KHANDAQ_ALERT_*`, `KHANDAQ_SMTP_*`,
      `KHANDAQ_MAPPINGS_PATH`, `KHANDAQ_ADAPTER_TIMEOUT_SECONDS`, `KHANDAQ_ADAPTER_OUTPUT_LIMIT_MB`,
      `KHANDAQ_API_TOKEN_TTL_DAYS`, `KHANDAQ_MIGRATION_DATABASE_URL`).
- [x] README and `deploy/README.md` link to the guide; links in the guide resolve to existing
      files.
- [x] Known gaps (no member route, no finding triage, `docker-socket` only, no scheduled deploy)
      are stated as gaps, not as instructions.
- [x] `TASKS.md` S12-5 entry, `docs/roadmap/sprints.md` and `handover.md` §7 updated.

## Test cases

Documentation only; no unit or integration test is added. Verifiable by inspection:

- `ls docs/guides/operator-guide.md` and the section headings.
- `grep -o 'KHANDAQ_[A-Z_]*' docs/guides/operator-guide.md | sort -u` — every name is in
  `api/src/khandaq/settings.py` (env prefix) or `deploy/.env.example`.
- `grep -o '/api/[a-z{}/_-]*' docs/guides/operator-guide.md | sort -u` against the router prefixes
  in `api/src/khandaq/routers/`.
- The local markdown link targets (`../../deploy/README.md`, `../architecture/04-…`, `../../SECURITY.md`)
  exist in the tree.

## Out of scope

- A member-management route or console form, a finding triage action, a scheduled staging deploy
  and the runner-host adapter execution — each needs its own spec (Sprint 12).
- Changes to `deploy/README.md`'s deployment sections: the guide links to them.
