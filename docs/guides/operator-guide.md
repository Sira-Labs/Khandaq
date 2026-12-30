# Operating Khandaq

*Day-2 work on a running instance: who may do what, the engagement routine, reports and
evidence, keys, backups, upgrades and troubleshooting. Standing an instance up is covered in
[`deploy/README.md`](../../deploy/README.md) (compose), [`deploy/caprover.md`](../../deploy/caprover.md)
(CapRover, staging + production) and the one-click template in `deploy/caprover/one-click/`. The
rules the software is built around are in
[`docs/architecture/04-engagement-scope-and-authz.md`](../architecture/04-engagement-scope-and-authz.md)
and [`SECURITY.md`](../../SECURITY.md).*

**Khandaq runs offensive tooling for authorised engagements only.** Everything below assumes the
engagement's targets are covered by signed authorisation; the scope lock, the audit log and the
evidence ledger are the proof of that, and are not optional steps.

## 1. Roles

Two layers, both enforced server-side on every route:

| Layer | Role | What it means |
|---|---|---|
| Organisation (`users.org_role`) | `admin` | Acts as `owner` on every engagement, reads `GET /api/deployment`, sees the **Deployment** page |
| | `member` | May create engagements; sees only the engagements they are a member of |
| | `read_only` | Capped at `viewer` on every engagement, whatever the membership row says |
| Engagement (`engagement_members.role`) | `owner` | Targets, scope, activate/close, audit log, target credentials and artefacts |
| | `operator` | Starts runs, creates and pauses campaigns, writes detections, imports traces |
| | `analyst` | Reads findings and reports, downloads evidence content, reads alerts |
| | `viewer` | Reads everything the engagement exposes except evidence content |

How the effective role is resolved (`api/src/khandaq/deps.py::effective_role`):

- an org `admin` is `owner` on every engagement;
- a `read_only` user is `viewer` on the engagements they are a member of;
- everybody else is their `engagement_members` row, or has no access at all (403) — there is no
  implicit access between engagements;
- `GET /api/auth/me` returns your own `org_role`; the console shows admin-only pages from it.

What each role needs for common calls:

| Call | Minimum role |
|---|---|
| `POST /api/engagements` | org `member` (never `read_only`) |
| `PUT /api/engagements/{id}/scope`, `POST …/activate`, `POST …/close`, `GET …/audit` | engagement `owner` |
| `POST /api/engagements/{id}/targets` | engagement `owner` |
| `POST …/members`, `PATCH …/members/{uid}`, `DELETE …/members/{uid}` | engagement `owner` |
| `PUT …/targets/{tid}/credential`, `PUT …/targets/{tid}/artefact` | engagement `owner` |
| `POST …/runs` | `owner` or `operator` |
| `POST …/campaigns`, `PATCH …/campaigns/{cid}`, `POST …/detections`, `POST …/traces/import` | `owner` or `operator` |
| `GET …/evidence/{eid}/content` | `owner`, `operator` or `analyst` (a `viewer` is refused) |
| `GET /api/deployment` | org `admin` |
| `GET …/alerts` | `owner`, `operator` or `analyst` |
| reads of engagement, targets, scope, members, runs, findings, ledger, reports | any member |

**Adding people.** The creator of an engagement becomes its `owner`; org `admin`s act as `owner`
everywhere. An owner manages the engagement's members in the **Members** panel of the engagement
page (add by email, change a role, remove; every member sees the list) or through the API
(specs 062, 063), and every change is in the engagement's audit log (`member.added`,
`member.role_changed`, `member.removed`). `$KHANDAQ_TOKEN` and `$API` are those of section 2:

```bash
# add a person who has signed in once: owner | operator | analyst | viewer
curl -X POST "$API/api/engagements/$ENG/members" -H "Authorization: Bearer $KHANDAQ_TOKEN" \
  -H 'Content-Type: application/json' -d '{"email": "analyst@example.org", "role": "operator"}'
# another role, or off the engagement (user_id from GET …/members)
curl -X PATCH "$API/api/engagements/$ENG/members/$USER_ID" -H "Authorization: Bearer $KHANDAQ_TOKEN" \
  -H 'Content-Type: application/json' -d '{"role": "analyst"}'
curl -X DELETE "$API/api/engagements/$ENG/members/$USER_ID" -H "Authorization: Bearer $KHANDAQ_TOKEN"
```

A user only exists after their first successful sign-in (`users` is filled from the OIDC `sub`),
so an unknown email answers 404 until then. The API refuses (409) to demote or remove the last
member who is effectively the engagement's owner, that is an `owner` row whose user is not org
`read_only`. Members can be changed in every state, a closed engagement included.

**Org roles (still a gap).** Org roles are set at first sign-in (`KHANDAQ_ADMIN_EMAIL`; every
other allowed login is `member`) and no route changes them. An admin changes one with the
**owner** database login (the `KHANDAQ_MIGRATION_DATABASE_URL` role, not the API's `khandaq_app`
login); no audit entry records it. The statement also bypasses the API's rule that an engagement
keeps an owner: `read_only` caps every engagement role at `viewer`. So run the check first:

```sql
-- the engagements this person is the only effective owner of (expect no rows)
SELECT e.id, e.name FROM engagements e
JOIN engagement_members m ON m.engagement_id = e.id AND m.role = 'owner'
JOIN users u ON u.id = m.user_id AND u.org_role <> 'read_only'
GROUP BY e.id, e.name
HAVING bool_and(u.email = 'analyst@example.org');
```

Give each engagement it lists another owner (the API above), and only when it returns no rows
change the org role; otherwise only an org `admin` can run those engagements afterwards:

```sql
-- another person's org role: admin | member | read_only
UPDATE users SET org_role = 'read_only' WHERE email = 'analyst@example.org';
```

## 2. The engagement routine

The console mirrors the API; both are shown. `$KHANDAQ_TOKEN` is a `khq_…` API token
(**API tokens** page, section 3.6) and `$API` is the public origin.

### 2.1 Draft: create, targets, scope

1. **Create the engagement** — console *Engagements* → new; or
   `POST /api/engagements {"name": "…", "client": "…"}`. The engagement starts in `draft`; its
   creator is `owner`. No runs are accepted yet.
2. **Declare the targets** — console *Set up this engagement*; or
   `POST /api/engagements/{id}/targets {"type": "...", "spec": {...}}`. The five target types are
   `llm_endpoint`, `agent`, `mcp_server`, `model_artifact` and `dataset`. A `model_artifact` or
   `dataset` target names its content by `sha256:` digest in the scope, and the owner uploads the
   bytes (`PUT …/targets/{tid}/artefact`, or the upload field on the target in the console);
   `KHANDAQ_ARTEFACT_MAX_MB` (default 64) caps one upload.
3. **Write the scope and the rules of engagement** — `PUT /api/engagements/{id}/scope` with
   `{"allow": {...}, "deny": [...], "roe": {...}}`. The console builds the allow rules from the
   declared targets, leaves `deny` empty and sends the *max requests per minute* field as
   `roe.max_requests_per_minute`. Default deny: a target is in scope only with an explicit allow
   rule and no deny rule. `roe` takes `max_requests_per_minute`, `windows` (test windows,
   `Mon-Fri 09:00-18:00 Europe/Zurich`) and `prohibited_techniques`. With a rate cap, a run must
   declare `params.rate_per_minute` at or below the cap, and an adapter that cannot hold that rate
   (neither `paces_requests` nor `forwarder_paced`) is refused.
   `POST …/scope-check {"target_id": "…", "adapter": "…"}` answers the run path's own decision
   (allowed or the reason) without starting anything.
4. **Credentials (optional)** — only when `KHANDAQ_CREDENTIAL_KEY` is set on the api and the worker:
   `PUT …/targets/{tid}/credential {"value": "…"}` stores one write-only secret per target for
   adapters that accept one (`accepts_credential` in `GET /api/adapters`). No route ever reads it
   back; it is redacted from findings, evidence and errors, and deleted when the engagement closes.
   The owner enters it; the console shows only *has credential*.

### 2.2 Activate

`POST /api/engagements/{id}/activate {"authorisation_ref": "SOW-2026-114, signed 1 Oct 2026"}`
(owner; the console's **Activate** button asks for the reference). Activation requires at least one
target, a saved scope and the authorisation reference; it **locks the scope** and the engagement is
`active` from then on. A draft can be closed (abandoned) without activation.

### 2.3 Run a suite

- Console *Run a suite*: pick the adapter, the target and the parameters; or
  `POST /api/engagements/{id}/runs {"adapter": "garak", "target_id": "…", "params": {...}}`
  (`owner` or `operator`). `GET /api/adapters` lists what is installed: version, phases,
  `offline`, `inputs`, `accepts_credential`, `paces_requests`, `forwarder_paced`.
- A run goes `queued` → `running` → `succeeded` or `failed`. A run the scope lock refuses is
  stored as **`rejected`** with its `reject_reason`, an audit entry `run.rejected`, and no container
  is started.
- Runs execute on the **worker**, which launches each adapter in its own container through the host
  Docker socket and reaches only the run's in-scope target (the per-run internal network and the
  framing forwarder, spec 012). `GET /api/version` on the api does not prove a worker is alive —
  the **Deployment** page or `GET /api/deployment` does.
- An adapter that needs content (`art`, `modelscan`, `modelaudit` on a `model_artifact` target, ART
  also a `dataset` target named in the run's parameters) reads the stored, verified content; the
  model and dataset must be named by digest in the scope's allow rules.

### 2.4 Read the findings

The console's **Findings** page lists the engagement's canonical findings, newest first, with a
severity filter and a drawer per finding (`rule_id`, severity, title, fingerprint, mappings, evidence
refs, `x-khandaq`). Tick **group by probe family** to get one section per probe family — the rule id
up to its second `.` or `:` boundary — worst family first, with the count and severities it holds.
API: `GET /api/engagements/{id}/findings[?severity=high]`.

Findings are a record of what a tool reported: there is no edit or delete route. A row carries a
`status` (default `open`) that an `owner` or `analyst` sets in the finding's drawer, with an
optional note that is kept in the audit log only; the inbox shows it and filters by it
(specs 060, 061). Dedup
marks one row per finding group `canonical` and links the others to it (`dedup_of`); severity is
the normalised scale and the mappings are the built-in ATLAS / OWASP / NIST table plus any overlay
(`KHANDAQ_MAPPINGS_PATH`).

### 2.5 Evidence and the ledger

- `GET /api/engagements/{id}/ledger` returns the hash-chain status: `count`, `root`, `entries` and
  `verify`. `POST …/ledger/verify` re-verifies the chain in the core.
- Evidence content is fetched with `GET …/evidence/{evidence_id}/content` (`owner`, `operator` or
  `analyst`). It is decrypted for that request with the evidence key; a `viewer` is refused and a
  download is audited (`evidence.downloaded`).
- The chain is append-only: nothing in the application updates or deletes an entry. A broken chain
  is a security incident — preserve the database and the object store before touching anything.

### 2.6 Reports

- `GET …/report` (JSON), `GET …/report.html` — the management summary and the technical finding
  list; both pin the ledger `{root, count}` they read and write a `report.exported` audit entry
  with that pin before answering.
- `GET …/report/navigator` — the findings as a MITRE ATLAS Navigator layer.
- `GET …/report/frameworks` and `…/report/frameworks.csv` — coverage per framework.
- Re-verification: `POST …/report/verify {"root": "sha256:…", "count": 3}` returns `ok`, the
  `current` chain, `appended_since` and `issued` (whether this instance's audit log holds the
  matching `report.exported`).
- Offline: save `GET …/ledger` to a file and run
  `khandaq-core ledger-verify <file> [--root <hash> --count <n>]` — exit 0 intact, 1 broken or pin
  mismatch, 2 unreadable input or an incomplete pin pair.

### 2.7 Campaigns and alerts

- A campaign re-runs the same adapter/target/params on an interval (`POST …/campaigns {"name",
  "adapter", "target_id", "params", "interval_minutes", "start_at"}`; the floor is
  `KHANDAQ_CAMPAIGN_MIN_INTERVAL_MINUTES`, default 60). `PATCH …/campaigns/{cid} {"enabled": false}`
  pauses it. `GET …/campaigns/{cid}/diffs` returns what changed (new, resolved, regressed) between
  runs; `…/runs` lists its runs. The console has a page per campaign.
- A **worsened** diff raises an alert: a signed webhook (`X-Khandaq-Signature`, dedup on
  `X-Khandaq-Delivery`) if `KHANDAQ_ALERT_WEBHOOK_URL` is set on the worker, and/or email if
  `KHANDAQ_ALERT_EMAIL_TO` and `KHANDAQ_SMTP_URL` are. `GET …/alerts` lists them. Alerts carry rule
  ids and counts, not finding text.
- Closing the engagement disables its campaigns in the same transaction.

### 2.8 Other evidence types (same engagement, same rules)

- **Model scanners** — ModelScan and ModelAudit on a `model_artifact` target; the *scanner
  consensus* panel (and `GET …/targets/{tid}/scanner-consensus`) compares their latest runs: what
  both report and what only one does.
- **Guardrail replays** — `guardrail-replay` runs an assessor's labelled corpus against an `agent`
  target's check endpoint; the *Guardrail* panel shows block rate, false-positive rate and drift.
- **Traces** — `POST …/traces/import` (OTel GenAI or Langfuse export, up to 2,000,000 bytes,
  `KHANDAQ_TRACE_MAX_IMPORTS` concurrent imports per API process, 429 beyond) and
  `GET …/incident-timeline`; traces are shown in the console.
- **Detections** — an `owner`/`operator` links a canonical finding to one imported span
  (`POST …/detections`, `GET`, `DELETE`), shown per engagement and in a finding's drawer.
- **AI-BOM** — `GET …/bom` (CycloneDX 1.7 JSON).

### 2.9 Close

`POST /api/engagements/{id}/close` (owner). Closing sets the state to `closed`, disables the
campaigns, deletes the stored target credentials, and leaves the engagement read-only: no new runs,
but findings, reports, the ledger and evidence stay readable and verifiable. Nothing deletes an
engagement or its evidence — retention is a data-protection decision made outside the app.

## 3. Platform operator: day-2

### 3.1 Health and status

- `GET /api/health` → `{"status": "ok", "role": "api", "env": "prod"}` — liveness only.
- `GET /api/version` → `{"app": "…", "schema_revision": "00NN_…"}` — the applied migration.
- `GET /api/deployment` (org admin; the **Deployment** page for admins) — whether the evidence key,
  object store, webhook and email alerts are set, the campaign floor, the mapping table versions
  and overlay, and each worker with its heartbeat: a worker reports every 30 s, `alive` means it
  reported in the last 2 minutes. Warnings appear when no worker is alive or a worker's mapping
  table differs from the api's. No secret, URL or address is shown.

### 3.2 Deploy and upgrade

- Every push to `main` publishes `ghcr.io/sira-labs/khandaq-api`, `-web` and the adapter images as
  `latest` and `sha-<short sha>` (`release.yml`). Redeploy the api, worker and web apps with the
  **`sha-…` tag**, not `latest` — a host can keep serving a cached `latest`.
- The api image runs `upgrade head` before it serves (retrying while the database comes up, ten
  attempts); if the migration still fails the container exits without serving. The worker never
  migrates. After a deploy check, in order: `GET /api/version` shows the new `schema_revision`;
  `GET /api/deployment` shows an alive worker with the settings you expect (alert settings live on
  the worker); then the smoke test:

  ```sh
  KHANDAQ_TOKEN=khq_… python3 deploy/smoke.py --url https://<public origin>
  ```

  It walks health, an engagement with the scope lock (allowed and refused), an `echo` run,
  findings, the ledger, report export and re-verification, the evidence route, a paused campaign,
  alerts and close — all with the in-process `echo` adapter, nothing leaves the api — and exits 0
  when every check passed. Revoke the token afterwards.
- Order: staging first, then the same image digests to production after the owner's approval
  (ADR-0010). Real engagement data and evidence live only on production.

### 3.3 Database logins

The api and worker connect as `khandaq_app`, which the api creates and re-checks on every boot with
row access only (it cannot rewrite or truncate the append-only audit, evidence or ledger tables).
Migrations run as the owner login in `KHANDAQ_MIGRATION_DATABASE_URL`, which the api drops from its
settings before serving. To rotate the app password: as the owner run
`ALTER ROLE khandaq_app PASSWORD '…'`, then update `KHANDAQ_DATABASE_URL` on the api and worker and
redeploy (the api never changes an existing login's password).

### 3.4 Keys and rotation

| Setting | Purpose | Rotation | If lost |
|---|---|---|---|
| `KHANDAQ_SESSION_SECRET` | Signs the browser session cookie | New value, redeploy | Everyone signed out; nothing else |
| `KHANDAQ_EVIDENCE_KEY` (≥ 32 chars) | Encrypts captured evidence at rest | New key in place, old value into `KHANDAQ_EVIDENCE_PREVIOUS_KEYS` (comma-separated); old objects are never re-encrypted | **Evidence bytes are unreadable.** The ledger still verifies, the content cannot be decrypted — back this key up separately, outside the server |
| `KHANDAQ_CREDENTIAL_KEY` (≥ 32 chars, same on api and worker, never the evidence key) | Encrypts stored target credentials (spec 028) | New key, old into `KHANDAQ_CREDENTIAL_PREVIOUS_KEYS`; a credential is re-encrypted when its owner next replaces it | Only the stored credentials; owners enter them again |
| `KHANDAQ_OBJECT_STORE_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` | Bucket-scoped object-store key for evidence | New key on the store, then on the api and worker | Evidence content cannot be read or written until restored; existing objects stay |

Production refuses a placeholder or short key at startup (`settings.validate_runtime`) — a bad
key change fails the deploy before the new container serves.

### 3.5 Backups and restore

Back up **Postgres**, the **evidence object store** and the **evidence key** — each separately, and
an encrypted copy of the bucket to a second location (it holds the only copy of captured evidence
and the ledger proofs). Production rules are in [`deploy/caprover.md`](../../deploy/caprover.md)
section 7: continuous WAL archiving with weekly full and daily delta base backups plus a nightly
`pg_dump -Fc`; restore drills run into a throwaway database **on production**, timed, then dropped
— never into staging. The evidence key is in neither the database nor the bucket: keep it in your
password manager or KMS as well, outside the backups.

### 3.6 Sign-in and access

- Sign-in is OIDC through the realm in `KHANDAQ_OIDC_ISSUER`; the realm brokers Google, GitHub and
  passkeys. `KHANDAQ_ADMIN_EMAIL` becomes org `admin` at the first verified sign-in with that
  email; `KHANDAQ_ALLOWED_EMAILS` (comma-separated) is who else may sign in. Anyone else is refused
  and audited as `auth.denied`.
- Users are bound to their OIDC `iss` + `sub` at first sign-in. If an account is deleted and
  recreated in Keycloak, its new `sub` is refused ("email is linked to another identity-provider
  account") so it can never inherit the old account; after confirming it is the same person, unlink
  it and let the next sign-in bind the new account:
  `UPDATE users SET oidc_issuer = NULL, oidc_subject = NULL WHERE email = '<their email>';`
- API tokens are per user (`POST /api/auth/tokens {"name": "…", "ttl_days": N}`, 1–365 days,
  default `KHANDAQ_API_TOKEN_TTL_DAYS` = 90; `GET /api/auth/tokens`; `DELETE /api/auth/tokens/{id}`
  to revoke; shown once, stored as a SHA-256 hash). Actions taken with a token are attributed in
  the audit log. The console's **API tokens** page creates, lists (with expiry) and revokes your own.

## 4. Troubleshooting

| Symptom | Where to look | Fix |
|---|---|---|
| Sign-in: **"Invalid parameter: redirect_uri"** | `KHANDAQ_PUBLIC_URL` on the api | It must equal the console's https origin; the callback is `KHANDAQ_PUBLIC_URL` + `/api/auth/callback`, exactly as the realm was rendered for. A value like `https://$$cap_appname-web.…` is an unfilled one-click default (the api refuses it) |
| Sign-in: **"identity provider cannot be reached"** | api log: `OIDC discovery failed` / `OIDC token exchange failed` / `OIDC signing keys unavailable` | Host not resolvable from the api container, realm missing (404 → import the realm), or Keycloak down; open `<issuer>/.well-known/openid-configuration` in a browser — it must return JSON |
| Signed in but **"no access"** | api log: `auth.denied` | The email is not in `KHANDAQ_ADMIN_EMAIL` / `KHANDAQ_ALLOWED_EMAILS`, or is linked to another identity account (see 3.6) |
| Deployment page: **no worker alive** | worker app log, `GET /api/deployment` | The worker app runs the api image with `KHANDAQ_ROLE=worker`; check its database URL, `DOCKER_GID` and that it can reach the socket |
| Run **`rejected`** | `reject_reason` on the run, audit `run.rejected` | The scope lock refused it: target not matched by an allow rule, matched a deny rule, outside the RoE window, over the rate cap, or the adapter/inputs do not fit (e.g. an adapter that needs content without stored, digest-named content). Fix the target/scope, not the check |
| Run **`failed`** | worker log (the run row has its state and timestamps; no error text on the run) | Adapter container, image pull, timeout (`KHANDAQ_ADAPTER_TIMEOUT_SECONDS`, 3600) or output cap (`KHANDAQ_ADAPTER_OUTPUT_LIMIT_MB`, 256) |
| **429** on an artefact upload or trace import | `KHANDAQ_ARTEFACT_MAX_UPLOADS` (2), `KHANDAQ_TRACE_MAX_IMPORTS` (2) | Another upload is in flight in this API process; retry |
| **502** from the console after a deploy | api log | The api is down or restarting: migrations run before serving, so a database that does not answer or a failed migration looks like this; check `GET /api/health` and the api log |
| Report verify `ok: false` | `broken_at`/`reason` in the answer, database and object store | A broken chain is an integrity incident: preserve the database and bucket, do not run further writes, treat the instance as compromised until explained |

## 5. Known gaps on `main` (spec 059)

Recorded so nobody hunts for a button that does not exist:

- **Org roles have no route** and are set with the SQL in section 1; engagement members are
  managed in the console or through the API (specs 062, 063), but only people who have signed
  in once can be added: there is no invitation.
- **Finding triage is a status and nothing more** — an `analyst` or `owner` sets it in the
  console's finding drawer or with `PATCH /api/engagements/{id}/findings/{finding_id}`
  (`{"status": "fixed", "note": "…"}`; the statuses are `open`, `triaged`, `accepted_risk`,
  `fixed`, `false_positive`; specs 060, 061). There is no assignment or comment on a finding,
  no triage of several findings at once, and the console does not show the audit log, where
  the notes are.
- **`GET /api/deployment` reports `adapter_runtime`**, and only `docker-socket` (shape A) is wired:
  the worker launches adapter containers on the host Docker socket. A dedicated runner host (shape
  B), SSO/SCIM and multi-node runners are still open (Sprint 12).
- **No scheduled deploy** — pushing to `main` publishes images; redeploying staging apps is a
  manual step (promotion to production stays the owner's call, ADR-0010).
