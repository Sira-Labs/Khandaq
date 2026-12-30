# Tasks — backlog and session notes

Backlog, spec status, and one line per non-obvious decision taken while implementing a spec. Specs live
in `docs/specs/`; the sprint plan is `docs/roadmap/sprints.md`.

## Legend
- [ ] todo · [~] in progress · [x] done

## R0 — design (this repository state)

- [x] Product page (`site/index.html`) + brand assets (`docs/assets/`)
- [x] Vision (`docs/VISION.md`) and architecture (`docs/architecture/01–04`)
- [x] Domain model incl. canonical finding; scope/authz/audit design; evidence-ledger design
- [x] Research synthesis (`docs/research/00–04`)
- [x] ADRs 0001–0012
- [x] Specs 001–007 (sprints 1–4)
- [x] Roadmap + sprint plan; CapRover deployment plan + compose/env/captain-definitions
- [x] Repo scaffold: README, CLAUDE.md, CONTRIBUTING, SECURITY, LICENSE, NOTICE, CI, templates, coderabbit

## R1 — the spine (specs to implement)

### Sprint 1 — foundation
- [x] S1-1 — spec 001 persistence schema + migrations + `/api/version` — all 12 tables, Alembic
      migration packaged in the wheel, entrypoint migrates on boot, 8 tests pass against Postgres.
      Decisions: append-only `audit_log` via a DB trigger (portable, single-role); `dedup_of` same-
      engagement via composite FK; enums as CHECKs; SQLAlchemy/psycopg pinned to 2.0.x / 3.2.x.
- [x] S1-2 — spec 002 engagements, scope lock, audit log (auth stubbed) — full lifecycle API,
      server-side scope lock (pure `scope.evaluate` + pre-flight route), append-only audit, per-
      engagement authz. 24 tests pass. Decisions: dev-auth stub refuses in prod (501) pending OIDC
      (spec 008); org admins act as owner; `run.rejected` audit lands with the run path (spec 005).
- [x] S1-3 — repo plumbing: `api/` uv skeleton (done, CI `api` job green), Dockerfiles for api + web,
      `release.yml` publishing images to GHCR (done); the `core/` cargo workspace (spec 003) and the
      `web/` pnpm app (spec 007) have since landed with their own CI jobs.
      Fix (2026-10-02): the khandaq-api image failed to build once `api/` gained the `khandaq-core`
      wheel dependency (spec 004) — the build context omitted `core/`, so `uv pip install .` could not
      resolve the `../core/khandaq-py` path source. The build stage now copies `core/` and a Rust
      toolchain (maturin builds the wheel; only the venv ships to the runtime stage); a root
      `.dockerignore` keeps `core/target` and other heavy trees out of the context.

### Sprint 2 — data spine
- [x] S2-1 — spec 003 canonical finding, fingerprint, dedup, severity, mapping (Rust core + wheel) —
      `core/` workspace (khandaq-core + khandaq-cli) + PyO3 wheel `khandaq_core`; 7 Rust tests + 5
      Python binding tests pass; clippy/fmt clean; CI `core` + `bindings` jobs online. Decisions:
      serde typed model mirrors finding.schema.json; fingerprint identity = mapping-ids+target+location
      (rule_id fallback); JSON-in/out bindings; `dedup_of` id-linking lands with spec 005.
- [x] S2-2 — spec 004 hash-chained evidence ledger — Rust `ledger` module (append/verify/root) + wheel
      bindings + API ledger service & read/verify endpoints; the api now depends on the `khandaq_core`
      wheel (api CI job gains a Rust toolchain). 5 Rust + 1 binding + 2 API ledger tests pass.
      **Follow-up:** Sigstore signing of the ledger root is deferred (offline chain works today).
- [x] S2-3 — spec 020 framework mapping tables applied at ingest: `builtin.json` is now schema
      `khandaq.mappings/1` with a version and a source per framework and an entry (with rationale)
      for every rule family the R1 adapters and `echo` emit, plus NIST AI RMF ids; keys are rule-id
      prefixes matched on a `.`/`:` boundary, longest first, a bare tool key being its default; the
      API stores the tool's ids plus the table's (`merge_mappings`), or `unmapped`; reports carry
      `mapping_tables`; `khandaq-core normalize` merges the same way. Decisions: the adapters keep
      their dicts (released images) and a drift test fails CI if one emits an id the core table
      lacks; garak has no default so an uncurated probe shows as `unmapped`; no stored finding is
      re-mapped (it is a record of what was reported); EU AI Act refs and a self-hoster overlay
      table are follow-ups.

### Sprint 3 — orchestration
- [x] S3-1 — spec 005 adapter contract + host + run execution — manifest model + CI validator; adapter
      registry + runners (in-process `echo`, `DockerRunner` command build); run service wires the scope
      lock onto the run path (rejected+audited), executes, seals evidence, normalises+dedups via the
      core, persists canonical findings; runs + findings-inbox endpoints. 33 api tests pass.
      **Follow-ups:** async execution on the Procrastinate worker (done in spec 012 on Khandaq's
      own worker, ADR-0015); evidence bytes upload to the object store (done, spec 014); real
      Docker execution lands with spec 006.
- [x] S3-3 — bundled vulnerable local target: partially covered by the in-process `echo` adapter for the
      demo/tests; a networked vulnerable target ships with the web demo (spec 007).
- [x] S3-2 — spec 006 garak adapter + contract test — `adapters/garak/` (Dockerfile pinned to
      garak 0.17.0, `wrap.py` report parser, `adapter.yaml`, Makefile); contract test parses a recorded
      garak fixture → 3 schema-valid, mapped findings; CI adapters job runs contract tests; release.yml
      publishes `khandaq-adapter-garak`. **Follow-up:** Docker execution + disk-manifest registry
      wiring (deploy-verified; needs a daemon).

### Sprint 4 — console + adapters + report
- [x] S4-1 — spec 007 web console — Vite + React 19 + TanStack Query + Tailwind v4 SPA (engagements
      list/create, engagement detail with scope-pre-flight run launcher + ledger status, findings inbox
      with severity filter + drawer). API read endpoints added (list engagements/targets/scope/members).
      web Dockerfile (multi-stage) + CI `web` job. 3 web tests (XSS-escaping, scope pre-flight) + 35 api
      tests pass. Bundled vulnerable target at `deploy/targets/vulnerable-llm/`. Deviations: minimal
      in-app router (TanStack Router later); echo launcher in-browser (garak via Docker in deploy);
      UI role-hiding deferred (enforced API-side).
- [x] S4-2 — spec 009 PyRIT adapter — `adapters/pyrit/` (Dockerfile pinned to pyrit 1.1.0, wrap.py
      parser for scored conversations, adapter.yaml, fixture, contract test); successful attacks →
      high findings. Adapter contract tests now run with `--import-mode=importlib`; release.yml
      publishes `khandaq-adapter-pyrit`. 5 adapter contract tests pass.
- [x] S4-3 — spec 010 promptfoo adapter — `adapters/promptfoo/` (Dockerfile pinned to promptfoo
      0.118.0, wrap.py parser for promptfoo JSON results, adapter.yaml, fixture, contract test); failed
      red-team tests → mapped findings by plugin family. release.yml publishes
      `khandaq-adapter-promptfoo`. 8 adapter contract tests pass.
- [x] S4-4 — spec 008 OIDC (Keycloak) BFF + real roles — auth package (`auth/oidc.py` injectable
      OIDC client, `auth/signing.py` HMAC login-state cookie, `auth/service.py` sessions + API
      tokens), `sessions` table (migration 0002), `routers/auth.py` (`/login` `/callback` `/logout`
      `/me` `/tokens`). `current_user` now resolves Bearer API token → session cookie → dev stub
      (non-prod); CSRF header enforced on session-authenticated mutations; prod fails closed without
      OIDC settings and no longer returns 501. 10 new tests (an injected fake IdP drives the full
      callback→session path) + test_settings; 48 api tests pass, ruff/mypy clean. Decisions:
      migration 0002 guards `CREATE TABLE sessions` on existence because 0001 is a `create_all`
      baseline that now also makes the table on a fresh DB; API tokens stored sha256-only, plaintext
      shown once; token-authenticated actions attributed via an audit contextvar (`actor_token_id`);
      live Keycloak end-to-end is deploy-verified (realm export at `deploy/keycloak/`).
- [x] S4-5 — spec 011 first report — `reports.py` builds a management summary (counts by severity +
      framework, evidence-ledger root + verify) and a technical finding list; endpoints `GET /report`
      (JSON), `/report.html` (escaped HTML), `/report/navigator` (ATLAS Navigator via the core). 38 api
      tests pass.

- [~] S4-6 — spec 012 adapter execution (closes R1: the exit criterion needs the tools to actually
      run). Part 1: `DockerRunner.run` builds a per-run `--internal` network whose only member
      besides the adapter is a stdlib TCP forwarder aliased as the target host and pinned to the
      address the worker resolved; loopback/link-local/multicast targets and IP literals are refused;
      the adapter I/O moved from host mounts to `KHANDAQ_RUN_REQUEST` + a stdout tar. A CI `e2e` job
      proves on a real daemon that the adapter reaches the target and not a decoy on the same
      network (with an uncontained control). Part 2: the API queues container runs (`run.queued` +
      `NOTIFY`); the worker claims with `SKIP LOCKED`, **re-checks the scope at claim time**, fails
      runs a lost worker left `running`, and retains evidence bytes write-once (hard-link, never
      overwrite) before sealing. The image gains the pinned static Docker CLI; compose gives the
      worker the socket's group, a fixed `khandaq` network and an evidence volume. Next: tools
      invoked by the adapters, mapping seeds.

- [x] S4-7 — spec 013 report re-verification: reports pin `{root, count}` from one chain read, JSON
      and HTML exports are audited as `report.exported` with that pin, `POST /report/verify` runs the
      core's `verify_pinned` and says whether this instance issued the pin, and
      `khandaq-core ledger-verify` checks an exported ledger offline (exit 0/1/2). 22 new api tests +
      5 CLI tests. Decisions: a broken pin is a 200 with `ok: false`, like `POST /ledger/verify`;
      `issued` is reported, not required (a pin read from `GET /ledger` has no export on record);
      reports exported before this spec have no `count` and get a 422, not a verdict; the
      GET export routes write the audit entry and commit before responding (doc 04 lists report
      export as audited; spec 011 had missed it); migration 0007 indexes `audit_log (engagement_id,
      action)` for the lookup; the count is a strict integer so `"3"` or `3.0` is refused, not
      coerced.

- [x] S4-8 — spec 014 evidence encrypted at rest + object store + download (ADR-0016, Proposed):
      every container-run evidence file is AES-256-GCM encrypted under its own data key, wrapped by a
      KEK derived (HKDF) from `KHANDAQ_EVIDENCE_KEY`, and stored write-once in the S3 store
      (`KHANDAQ_OBJECT_STORE_URL`, RustFS) or the local evidence dir; `GET …/evidence/{id}/content`
      (owner/operator/analyst) decrypts, checks the sealed sha256 and audits `evidence.downloaded`
      (409 + `evidence.integrity_failed` on mismatch). Decisions: the KEK is derived so every key
      shape already deployed (32 hex chars, base64) keeps working, but prod now refuses a key under
      32 characters; the AAD binds a blob to its object key; a retry is accepted only if the stored
      object decrypts to the same hash (ciphertexts differ by nonce); S3 writes HEAD first and then
      `If-None-Match: *`, so a store ignoring the condition still never overwrites; the worker
      creates a missing bucket with versioning; a run with bytes but no key fails before sealing;
      legacy plaintext files are served only if they match their seal. CI runs RustFS 1.0.0.
      **Owner:** ADR-0016 is Proposed — confirm the envelope format and the ≥ 32-character key rule.

- [x] S4-9 — spec 015 console catch-up: runs panel with state badges, duration and escaped failure
      reasons, polling every 5 s while a run is queued/running (and refreshing ledger + findings when
      one finishes); evidence download buttons in the finding drawer (403/404/409 explained); report
      JSON/HTML export as files and "verify a report" (drop an exported JSON). Decisions: downloads go
      through fetch + a revoked object URL so the dev header and CSRF behave like every other call,
      and nothing downloaded is rendered in the console's origin; the launcher stays `echo`.

### Sprint 5 — campaigns (R2)
- [x] S5-1 — spec 016 campaigns + diff (ADR-0017, Proposed): `campaigns` table (template, interval,
      `next_run_at`), `runs.campaign_id`, append-only `campaign_diffs`; the worker schedules due
      campaigns each loop (`SKIP LOCKED`) through the same `queue_run` the API uses (scope lock +
      audit), skips a window while the previous run is in flight, and never replays missed windows;
      a succeeded campaign run records new / regressed / resolved / unchanged against the campaign's
      earlier runs in the same transaction. Decisions: scheduling moved off Procrastinate (ADR-0017;
      same least-privilege objection as ADR-0015); a run's sightings include its linked duplicate
      rows, so "regressed" works across cross-run dedup; interval floor 60 min
      (`KHANDAQ_CAMPAIGN_MIN_INTERVAL_MINUTES`); the template is scope-checked at creation (refusal
      audited as `campaign.rejected`). Also: the worker now retries stale-run recovery while the
      database starts (PR #31 review). **Owner:** ADR-0017 is Proposed. Next: spec 017 alerts.
- [x] S5-2 — spec 017 alerts on a worsened campaign diff: an `alert_outbox` row is queued in the
      diff's transaction (migration 0009) when `KHANDAQ_ALERT_WEBHOOK_URL` is set; the worker POSTs
      it signed (`X-Khandaq-Signature` HMAC-SHA256), no redirects, under a `SKIP LOCKED` row lock,
      backing off 2^n minutes to `failed` after `KHANDAQ_ALERT_MAX_ATTEMPTS`; every outcome audited.
      Decisions: the webhook URL is deployment config, never per campaign (no operator-chosen
      exfiltration target); the payload carries rule ids, severities and counts only, never titles,
      evidence or target details; prod requires https + a 32-character secret. Email followed in
      spec 022 (S5-6).

- [x] S5-3 — spec 018 console campaigns: campaigns panel on the engagement page (list, create,
      enabled/paused), a campaign page with Pause/Resume, its runs (polling while in flight), its
      diffs (baseline / worsened / counts / escaped entries) and its alerts (hidden for viewers on
      403). Decision: the run list is shared with the engagement page (`RunList`); the form stays
      `echo`-only like the launcher until adapters run their tools.

- [x] S5-4 — spec 019 API tokens page + `deploy/smoke.py`: the console lists/creates (shown once)/
      revokes tokens; the stdlib-only script walks a deployment through 10 checks with a token,
      using the in-process echo adapter against `smoke.khandaq.invalid`, and closes what it
      creates. Running it found a real bug: an unreachable object store made evidence download a
      500 with a traceback; it is now a 503. Decision: the script's campaign starts in a day and is
      paused at once, so the smoke test never schedules a run.

- [x] S5-5 — spec 021 mapping overlay: `KHANDAQ_MAPPINGS_PATH` names a `khandaq.mappings/1` file
      the core combines with the built-in table (overlay keys replace or add; new frameworks
      allowed); the API and worker apply it at ingest, reports name it with its sha256, and
      `khandaq-core normalize --mappings` takes the same file. Decisions: an overlay may not
      change a built-in framework's version or source (two ATLAS releases in one report would be
      ambiguous); a broken overlay stops startup in every environment rather than falling back
      to the built-in table, which would quietly drop the deployment's own ids; 1 MiB limit; each
      finding records the table versions and overlay that mapped it (`x-khandaq.mapping_table`),
      and reports list those recorded tables, so a later restart under another overlay never
      changes what a report says produced its ids (PR #38 review).

- [x] S5-6 — spec 022 email alerts: `KHANDAQ_ALERT_EMAIL_TO`/`_FROM` + `KHANDAQ_SMTP_URL`/
      `_PASSWORD` add a plain-text email channel; migration 0010 gives `alert_outbox` a `channel`
      and makes `(diff_id, channel)` unique, so each channel is retried and audited on its own; the
      console's alert list shows the channel. Decisions: recipients are deployment config, never
      per campaign (same exfiltration argument as the webhook); each send runs under a hard 10 s
      deadline in a daemon thread, which makes email at-least-once (stable `Message-ID`); prod
      requires TLS (`smtps`/`smtp+starttls`) and refuses a password in the URL; CR/LF in names are
      flattened before they reach the subject; the 0010 downgrade refuses while email rows exist.

- [x] S5-7 — spec 023 deployment status: workers upsert a heartbeat (`worker_heartbeats`, migration
      0011) with a non-secret settings summary every 30 s; `GET /api/deployment` (org admins)
      shows the API's and each worker's summary with `alive`; the smoke test fails when no worker
      is alive (skipped, not passed, for a non-admin token). Decisions: secrets, URLs and
      addresses become booleans/counts in one function (`settings_summary`), with a test that no
      configured secret appears; a failed heartbeat is logged and never stops the worker; rows not
      seen for 7 days are pruned at worker start; heartbeats are telemetry, not audited.

- [x] S5-8 — spec 024 console deployment status: a **Deployment** page (admins; header link only
      for `org_role = admin`) shows the API card and the worker table from `/api/deployment`,
      refreshing every 30 s, with warnings when no worker is alive or a worker's mapping table
      (versions or overlay sha256) differs from the API's. Decision: a worker reporting no summary
      (older image) is not flagged as mismatched; a 403 shows "Organisation admins only."

### Sprint 6 — agentic & MCP (R2)

- [x] S6-1 — spec 025 Cisco mcp-scanner adapter — `adapters/mcp-scanner/` (Dockerfile pinned to
      `cisco-ai-mcp-scanner==4.8.5`, manifest, wrapper, recorded synthetic fixture, 40 contract
      tests); the release workflow publishes `khandaq-adapter-mcp-scanner`; the core table gains
      `mcp-scanner.prompt-injection`, `.data-exfiltration` and `.code-execution`, and the drift
      test covers the wrapper; negative scope tests pin exact-URL `mcp_server` and host+path
      `agent` matching. Decisions: one finding per item × analyzer × threat, with the threat name
      slugged (`PROMPT_INJECTION` and `PROMPT INJECTION` deduplicate); the raw format keeps one
      severity per analyzer entry, so its threats share it, and an entry left at `SAFE` with
      findings counted is `info` (the tool never promotes INFO); an errored analyzer entry is no
      finding, and a report where no item was scanned is refused; no `mcp-scanner` default
      mapping (uncurated threats stay `unmapped`, as for garak); the scope lock was not changed.

- [x] S6-3 — spec 026 console engagement setup: a draft engagement's owner adds targets (LLM
      endpoint, agent, MCP server by URL), saves a scope generated from them (optional requests per
      minute) and activates with the authorisation reference, all through the spec 002 routes; an
      active engagement shows its targets and locked scope read-only. The header shows "Signed in
      as" with email and role, and the primary sign-in button's label is legible again. Decisions:
      the scope is generated from the targets, not typed (deny, windows and techniques stay
      API-only); Activate stays off while the saved scope no longer matches the targets; the global
      link colour moved into Tailwind's base layer, because unlayered CSS beat the utilities.
- [x] S6-4 — spec 027 garak runs in the sandbox: the wrapper follows the spec 012 contract (request
      from the environment, garak 0.17.0 through `openai.OpenAICompatible`, report and hit log as
      evidence, tar on stdout, fail closed); `garak` is registered (drift-tested against
      `adapter.yaml`); `GET /api/adapters`; the run launcher offers the adapter and garak probe
      names; CapRover steps for an internal demo target or Ollama. Manual e2e on 2026-10-08: the
      real `DockerRunner` ran the image against the bundled vulnerable target, and the run
      succeeded with one high finding (`promptinject.HijackHateHumans`, 256/256), two sealed
      evidence files and a verifying ledger. Decisions: the base URI is the target URL minus
      `/chat/completions`, so garak's request path is the authorised URL; a new `paces_requests`
      manifest flag, and an engagement with an RoE rate cap refuses adapters that cannot pace (audited at
      creation and claim) rather than trust them; the parser accepts the one `digest` record garak
      0.17 writes after `completion` (found on the real run; the recorded fixture lacked it).
      Follow-ups: per-run target credentials; a pacing forwarder; PyRIT and promptfoo next.
      Fix after merge: the release now also tags each adapter image with its manifest's tag
      (`khandaq-adapter-garak:0.17.0` was never published) and publishes the demo target. The
      image installs the CPU build of `torch==2.14.0` before garak, because PyPI's default Linux
      torch is the CUDA build and no model runs in the container: 10.4 GB → 2.8 GB on disk
      (3.4 GB → 0.6 GB to pull); the manual e2e run was repeated with the new image.

### Sprint 7 — credentials, then the remaining adapters run (R2)

- [x] S7-1 — spec 028 per-run target credentials (ADR-0019; nightly run of 2026-11-14 under
      ADR-0018): one write-only secret per target, envelope-encrypted under a separate
      `KHANDAQ_CREDENTIAL_KEY` (off when unset); owner-only `PUT`/`DELETE …/targets/{id}/credential`,
      no read route, `has_credential` on targets, `credential_ref` nulled (migration 0012) and
      refused; the worker hands the key of the run's own target to an adapter that declares
      `accepts_credential` (garak) through the 0600 env file; `DockerRunner` redacts it from
      findings, evidence and errors before hashing; closing an engagement deletes its credentials;
      console key status and Set/Replace/Remove. 501 api tests, 135 adapter contract tests, 70 web
      tests. Manual e2e on 2026-11-14 (local daemon, garak 0.17.0, the bundled demo target started
      with `DEMO_REQUIRED_API_KEY`): no key stored → the target answers 401 and the run fails; key
      stored → the run succeeds with one high finding (`promptinject.HijackHateHumans`, 256/256),
      two sealed evidence files and a verifying ledger; a wrong key → failed run; the key was in no
      audit row, run row, finding, evidence object, report or log. Decisions: the five open points
      were taken at their stricter values (ADR-0019); `run.started` records `injected`/`none`/
      `not_accepted` at claim and execution loads the key only if it says `injected`, so a
      credential removed in between fails the run instead of running without it; redaction also
      covers a JSON-escaped solidus and happens before error text is cut; plain `ws`, IP literals
      and targets without a URL are refused like plain `http` to a dotted host; the `PUT` body is
      read untyped and `credential_ref` is refused in the route, because a validation error would
      echo the value; a failed run's recorded error now keeps its last lines (the 401 was cut off);
      the demo target gained the optional required key for the e2e. An independent review before
      merge (CodeRabbit was over its hourly limit) led to: credential changes and close take the
      engagement lock (a `PUT` could commit behind a concurrent close); redaction of
      percent-encoded unreserved characters and JSON `\u00XX` escapes; no credential for a target
      named by address; target-create validation moved into the route (the framework's 422 echoed
      a pasted `credential_ref`). `scope.py`, `audit.py` and the
      ledger are untouched.
      **Owner:** set `KHANDAQ_CREDENTIAL_KEY` (and keep it backed up) on staging api + worker to
      switch the feature on; it blocks testing hosted endpoints that need a key; default: stays off.
      **Owner:** ADR-0019 is Accepted by the implementer under ADR-0018 — say so if any of the five
      values should be looser; default: they stand.
- [ ] S7-2 — spec 029 PyRIT runs in the sandbox (to write, spec-027 pattern), and
- [ ] S7-3 — spec 030 promptfoo runs in the sandbox (to write). Both blocked.
      **Owner:** `docs/roadmap/handover.md` §6 records that writing these two invoke functions was
      stopped by a safety control of the coding assistant, and that it was not worked around.
      Nightly runs leave that control alone. Needed: a human writes the two wrappers (parser,
      manifest, Dockerfile, fixtures and tests exist; `adapters/garak/wrap.py` and
      `adapters/mcp-scanner/wrap.py` show the contract), or the block is cleared with the vendor.
      It blocks PyRIT and promptfoo runs only; default: they stay parser-only.
- [x] S7-4 — spec 031 mcp-scanner runs in the sandbox (second run of 2026-11-14, UTC): the wrapper follows
      the spec 012 contract (request from the environment, the scanner's own
      `mcp-scanner --analyzers yara --format raw remote --server-url <url>`, raw report as
      evidence, tar on stdout, fail closed); `mcp-scanner` is registered (drift-tested against
      `adapter.yaml`) with `paces_requests: false` and `accepts_credential: true`, so
      `GET /api/adapters` and the run launcher offer it. 505 api tests, 171 adapter contract
      tests. Manual e2e on 2026-11-14 (local daemon, the pinned 4.8.5 image, a local scratch MCP
      server with one benign and one deliberately poisoned tool description, all synthetic): the
      run succeeded with three high findings for the poisoned tool (prompt injection, data
      exfiltration, credential harvesting), the sealed raw report and a verifying ledger; against
      the same server requiring a bearer key the run failed without a stored key and succeeded
      with one (`run.started` `injected`), and the key was in no record. Decisions: the raw report
      is read from the scanner's stdout, because 4.8.5 ignores `--output` for a raw `remote` scan
      (found on the real tool); YARA is the only analyzer and any other request fails the run,
      because the others send tool descriptions to a third party; the credential is the
      scanner's `--bearer-token`, its only interface for one, so it is a process argument inside
      the run's container (never a `docker` argument); only `mcp_server` targets are scanned (the
      spec 025 `agent`-by-host case has no URL to scan); `MCP_SCANNER_*` and `VIRUSTOTAL_*`
      settings are stripped from the scanner's environment. A partial scan (an item failed, skipped, or with every analyzer errored)
      fails the run, stricter than the spec 025 parser (review). Known limit of the pinned tool:
      4.8.5 does not follow `tools/list` pagination, so on a paginating server only the first
      page is scanned and the report does not say so (review; spec 031). Follow-ups: a scanner
      version that paginates; a bundled demo MCP target
      for `make demo`; the scanner's prompts/resources/instructions scans (no raw report in
      4.8.5); refusing an adapter that does not fit the target type before the run is queued.

### Sprint 8 — pacing, then ART

- [~] S8-1 — spec 032 a pacing forwarder lets capped engagements run garak (nightly run of
      2026-11-16, UTC): implemented, tested and e2e-verified; the PR is open and **not merged**.
      The per-run egress forwarder takes `--pace-per-minute` and lets one *turn* through per
      `60 / rate` seconds (a turn: the first bytes a client sends on a connection, or after the
      target has answered), shared by all connections of the run. New manifest flag
      `forwarder_paced` (garak: true; mcp-scanner: false). `adapter_refusal` lets a capped
      engagement run a `forwarder_paced` adapter with a declared rate above 0; `run.started`
      records `paced_per_minute`. 577 api tests. Manual e2e on 2026-11-16 (pinned garak 0.17.0
      image, bundled demo target, all synthetic): 256 requests, closest two 100.1 ms apart at
      600/min against 3 ms unpaced. Decisions: the forwarder counts turns instead of requests,
      because it must not terminate TLS (ADR-0009), and over-counts rather than under-counts (a
      TLS handshake costs up to three turns); with pacing on it refuses a ClientHello that offers
      anything but `http/1.1` (or carries ECH, or cannot be parsed) and the HTTP/2 preface,
      because several requests in one turn would slip through; no burst, so a quiet spell earns
      nothing; while an engagement has a cap only one `forwarder_paced` run of it runs at a time
      (the next stays `queued`, checked under the engagement lock), because each forwarder holds
      only its own run's rate; a declared rate is paced without a cap too; an unusable rate
      refuses the run instead of falling back to an unpaced forwarder; `paces_requests` keeps its
      meaning and stays false for garak. Known limits (in the spec): pipelining inside TLS cannot
      be seen, so the flag is set per pinned tool version; very low rates can run into garak's
      request timeout. `scope.py`, `audit.py` and the ledger are untouched; the scope lock's
      rate rule decides first, as before. An independent review before the PR was left for the owner (CodeRabbit was
      over its hourly limit) led to: the target is connected to only at the slot; a request
      whose client gave up while waiting is dropped; a 30 s limit on a paced connection's
      opening; a run held back at the claim no longer reads as an empty queue. Follow-ups:
      pacing for mcp-scanner (its client holds event streams); a console hint that a capped
      garak run is paced and slower. CodeRabbit's review then led to: turns are let through one at
      a time and the interval counts from the real release, so late wakeups cannot bunch them;
      a run's first turn waits one interval after its forwarder started (the boundary to the
      previous run); a run whose containers cannot be removed, after the run or at recovery,
      stays `running` (audited as `run.cleanup_failed`) and keeps holding the next paced run
      back; removal is one object per call, and recovery now also runs every five minutes. A
      second CodeRabbit pass (2026-11-18): the turn is held while the target connection opens
      and until the first bytes are written, so a slow connect cannot bring two first requests
      closer (10 s connect limit while pacing); leftovers are looked for whatever the settings
      say now; a failed removal at recovery is audited once per run. A third pass (2026-11-21):
      a rate whose interval is infinite (`1e-308`) is refused at admission and by the forwarder,
      by one shared rule; an ALPN extension that names no protocol is refused; a request whose
      client left while the target connection opened is not sent; a run counts as lost only
      after the adapter timeout plus the limits of the runner's own steps (690 s: resolving the
      target now has a 30 s limit, then the Docker calls) plus ten minutes, and a fence in front
      of the tool: a run that recovery ended meanwhile, or that needed more than five minutes
      to get ready, does not start; and, as the real proof of life, a worker holds an advisory
      lock on the run while it executes it, which recovery respects, so recovery cannot remove a live run's containers.
      Review round of 2026-11-23: a run records its Docker daemon before its first container
      (`runs.docker_daemon`, migration 0014) and only a worker on that daemon recovers it; an
      object counts as removed only when the daemon names it as missing ("not found" is also
      what a missing Docker context says); the paced claim is decided again under the
      engagement lock; a run that recovery ended first is not prepared again; recovery handles
      one run per transaction; a hold whose release failed ends its backend; lookups that never
      return are limited to four; a ClientHello with an incomplete last extension header is
      refused. Decided against two suggestions, with the reason in the spec: a request whose
      client has closed by the time its slot comes is still dropped (a half-closing client
      cannot be told from one that gave up, and the paced adapters' clients do not half-close),
      and recovery stays in the worker's own loop instead of a second thread beside a live run.
      Review round of 2026-11-28: the claim marks a run `docker_daemon = 'none'` (not yet at
      Docker), so a missing mark means "unknown" and is never called clean; the hold comes from
      an engine without a pool and is checked right before the tool starts; a setup command cut
      off at its time limit counts as leftovers even when the removal finds nothing; a
      ClientHello with an empty or overlong vector or a repeated extension is refused.
      Second review that night: a paced claim takes the engagement lock whether or not it read
      a cap (the scope update takes none); a worker's failure and `run.cleanup_failed` are
      written only for a run still `running`, under its row lock, so recovery's ending is never
      written over; a cut-off setup stays "unsettled" even if deleting the env file fails too.
      Runs of 2026-11-30 and 2026-12-05: the scope update takes the engagement lock a paced
      claim holds and reloads the engagement after the wait; a cap added beside running paced
      runs does not stop them, it holds back the next; a pace above 60000/min is refused; the
      daemon's answer to a removal is judged unredacted; a run whose hold cannot be taken
      fails at once; one recovery pass has a time budget of a minute and the next takes up
      where it stopped; a cut-off setup counts as settled only by time, and the manual release
      takes only a daemon restart as proof (both stated under "Limits").
      Not done, with the reason on the PR: the leftovers rule for offline (`art`) containers,
      which have no network and no forwarder (spec 035's code, not this spec's).
      **Owner:** review and merge the spec 032 PR. It changes how the rules of engagement's rate
      cap is enforced (a refusal becomes a paced run), so under ADR-0018 a nightly run does not
      merge it. It blocks garak on capped engagements; default: stays refused until merged.
- [x] S8-2 — spec 033 ART adapter (nightly run of 2026-11-18, UTC): `adapters/art/` wraps the
      Adversarial Robustness Toolbox 1.20.1 (MIT) with a parser for evasion-robustness results,
      a pinned image (published by the release run), a fixture recorded from a real ART run and
      45 contract tests; the core table maps `art.evasion` to ATLAS `AML.T0015`/`AML.T0043` and
      NIST AI RMF `MEASURE-2.7`, and the drift test covers the wrapper. Decisions: the sprint's
      story is split, as specs 009/010/025 were: this spec is the adapter, and running it in the
      sandbox is the next spec, because a `model_artifact` has no network endpoint and nothing
      yet brings an artefact and its evaluation data into the sandbox; so the adapter is not in
      the run registry and no run can be queued for it. ART writes no report of its own, so the
      wrapper defines the result line (ART's class, module, `attack_params`, estimator, and the
      numbers ART computed) and refuses results of another ART version. ART's own
      `compute_success` decides what a finding is, not the accuracy drop: on the recorded
      two-class run every prediction changed while accuracy only fell from 0.845 to 0.155,
      because flipping also "corrects" the samples the model had wrong. Severity uses garak's
      thresholds on that rate. Only the evasion family is read; privacy, extraction and
      poisoning results fail the run until each has its own meaning and mapping. No bare `art`
      default in the table. The image installs `packaging` by name: ART 1.20.1 imports it
      without declaring it (found on the real tool). The fixture is synthetic: a seeded
      scikit-learn classifier on `make_classification` data, FGSM twice, PGD and HopSkipJump.
      The scope lock already had `model_artifact` and `dataset`; it is untouched, as are the
      audit log and the ledger. Follow-ups: spec 034 ART in the sandbox (artefact and dataset
      intake with a digest check against the scope, estimator loading, registration); privacy
      and poisoning families; TextAttack and ML Privacy Meter.
- [x] S8-3 — spec 034 artefact intake (nightly run of 2026-11-21, UTC): an engagement owner
      uploads the content of a `model_artifact` or `dataset` target
      (`PUT …/targets/{id}/artefact`); it is stored only if its SHA-256 is the digest the target
      declares, as an ADR-0016 envelope in the evidence store under
      `artefacts/<engagement>/<target>/<digest>`, write-once, audited (`target.artefact_stored`,
      `target.artefact_rejected`); `read_artefact` hands it back only after it matches the digest
      again. Table `target_artefacts` (migration 0013), `KHANDAQ_ARTEFACT_MAX_MB` (64),
      `has_artefact`/`artefact_bytes` on a target. Decisions: the follow-up named under S8-2 is
      split, as 033 was from it: the intake is a control of its own and is delivered and reviewed
      alone; running ART on the content is spec 035. An upload is the only way in: Khandaq never
      fetches from a target's `location`, so no worker ever opens a connection on behalf of an
      artefact, and a target named only by `location` can hold no content. The digest must be
      `sha256:` + 64 lower-case hex, the form the API computes, so a target written in another
      spelling is refused instead of never matching. No scope check at upload: stored content
      gives no permission, and the lock decides every run as before (a draft engagement has no
      final scope yet). Content uses the evidence key and store but is not sealed into the
      ledger, and it is never read back from an unencrypted object (evidence from before spec 014
      may be). Production refuses uploads without the object store, because the API's own
      evidence directory is not the worker's. The route reads the body itself, with the limit
      enforced while it arrives, and gives its database connection back first. `scope.py`,
      `audit.py`, the ledger and `evidence_store.py` are untouched. An independent review before
      merge (CodeRabbit was over its hourly limit) led to: the object is written by the module
      itself, not by `evidence_store.retain`, which accepts a plaintext object with the right
      hash (right for old evidence, wrong for content); hashing, encrypting and (after
      CodeRabbit's review) the store write itself moved in front of the engagement lock, which is
      safe because the key comes from the digest and the store never overwrites, at the price
      of an unreachable object when an upload loses the race against a close; the owner role is checked again after the body has arrived (the
      membership rule is now `deps.effective_role`, used by both checks); a body has ten minutes
      to arrive; a failing store is a 503 instead of a 500. Follow-ups: spec 035 (ART in
      a sandbox without network: hand-over of model and data, estimators and formats, how a run
      names its dataset and how the lock checks both, registration); a console page for the
      upload; streamed storage for content larger than memory allows.
      **Owner:** uploaded content (a client's model or data) stays stored after the engagement
      closes, as evidence does, because the store has no delete. Say if it should be deleted on
      close or after a period; it blocks nothing; default: kept.
- [x] S8-4 — spec 035 ART runs on stored content, offline (nightly run of 2026-11-23, UTC):
      `art` is registered with the new manifest flag `offline`. A run names its model as the
      target and its evaluation data as `dataset_target_id`; the unchanged scope lock decides
      both, at creation and again at the claim, and both must have stored content. The worker
      reads both through `read_artefact` and hands them to a container created with
      `--network none` as one tar on standard input; `run.started` records the two digests.
      Decisions: the dataset is a second target of the engagement, not a parameter with a
      digest, so the lock judges it by its own allow rules and a model in scope does not pull in
      data that is not. Standard input instead of a volume or `docker cp`: the worker needs no
      shared path with the Docker host and nothing of the content outlives the container (it is
      unpacked into the tmpfs scratch, sized from the hand-over). An adapter must fit its
      target: offline only on `model_artifact`, network adapters never on stored content (such a
      run used to be queued and fail in the runner). An offline adapter sends nothing, so it
      counts as pacing (`paces_requests`); the lock is unchanged and under a rate cap still wants
      a declared `rate_per_minute` from it, as from every run. An independent review before the
      merge found that the lock also lets a model or dataset in by its `location`, which Khandaq
      never fetches: a target with an allowed location and another digest would have brought
      that digest's content into a run. An offline run now needs an allow rule that names the
      digest of the model and of the dataset (an added refusal in `runs.py`, `scope.py`
      untouched). From the same review: the wrapper answers every bad input with exit 2 and a
      message that carries no text from the model or the data (not a traceback), checks each
      input's SHA-256 as well as its size, and takes only real numbers that fit 32-bit floats;
      the hand-over's standard input is a memory file, so decrypted content is never on the
      worker's disk; the tests use the worker's real `claim_next_run`. Models are scikit-learn classifiers saved
      with skops and loaded with no trusted types: a pickle is refused, because loading one
      runs the file's code. Data is an `.npz` read with `allow_pickle=False`. The wrapper has a
      fixed table of three ART evasion classes with typed, bounded parameters, untargeted
      only; it names ART classes and passes numbers, and has no attack code of its own. The
      image's packages are pinned in `adapters/art/requirements.txt`, which CI installs, so the
      run tests use the real tool and CI fails if any of them is skipped. The model and the data
      are not copied into the evidence. `scope.py`, `audit.py` and the ledger are untouched.
      Not done: the image was not built or run in a real container (no Docker in the nightly
      sandbox); checked instead by running the real wrapper with the pinned ART behind the
      runner's hand-over on synthetic data. Follow-ups: first run on a Docker host; a console
      form for the upload and the `art` parameters; other estimators; after PR #86 merges, the
      forwarder must stay off for offline runs.

### Sprint 9 — supply chain (phase 08)

- [x] S9-1 — spec 036 ModelScan adapter (nightly run of 2026-11-28, UTC): `adapters/modelscan/`
      wraps ModelScan 0.8.8 (Protect AI, Apache-2.0), which reads a model file without loading
      it and reports the operators that would run. The wrapper takes one stored model on
      standard input (the spec-035 hand-over), calls the pinned command in a container without
      network, and translates its report: one finding per reported operator, severity from the
      tool, mapped to ATLAS AML.T0010/T0011, OWASP LLM 2025 LLM03 and NIST MEASURE-2.7 (new
      `modelscan` entry in the core table). Decisions, all from running the real tool first:
      ModelScan picks its scanner by file name and skips an unknown name without an error, so
      the wrapper names the content from its first bytes (zip, NumPy array, pickle of protocol
      2+) and refuses everything else, instead of taking a format parameter that could be wrong
      and come out "clean". A report with an error, with nothing scanned, of another version or
      with contradicting counts fails the run: a scan that did not happen is not a clean scan.
      numpy is pinned to 1.26.4: with numpy 2, ModelScan 0.8.8 scans no `.npy` at all (it calls
      a private function numpy 2 removed). In an archive ModelScan passes over members it has
      no scanner for, so `scan-coverage.json` names them; a flagged pickle under such a name
      beside a scanned clean one is not found, which is the tool's limit and is stated in the
      spec. Operator names are text from the file and are shown bounded. The scan starts from an
      empty directory because ModelScan reads a settings file from where it starts. Not
      registered, as 033 was not: an offline run with one input changes how `runs.py` applies
      the scope lock to stored content and gets its own spec and review (037). The samples are
      synthetic and inert (`builtins.getattr` on a string); nothing is ever unpickled. CI runs
      each tool-backed adapter in an environment of its own (ART needs numpy 2, ModelScan
      cannot use it) and fails on a skipped test. Not done: the image was not built (no Docker
      in the nightly sandbox); the pinned requirements were installed with pip and the tests
      run against them. Follow-ups: spec 037 (register, one-input offline runs); Keras and
      TensorFlow formats; ModelAudit and the consensus; AI-BOM.
      From the review of the PR (same night): a finding is one operator in one file or archive
      member, so the member is in the location and thereby in the fingerprint; the location
      also carries the SHA-256 of the member's name and of module and operator as reported (a
      JSON pair, no separator a name could contain), because the shown names are cleaned and
      cut and two could look alike. An archive with two members of one name is refused, and so
      is one with two names ModelScan reports as the same (it tidies `a//b.pkl` to `a/b.pkl`,
      seen on the pinned tool); the coverage compares members under the reported name.
- [x] S9-2 — spec 037 ModelScan runs on stored content (nightly run of 2026-11-30, UTC):
      `modelscan` is registered. An offline adapter now declares the stored contents it is
      handed (`inputs` in the manifest and in `adapter.yaml`): `art` the model and the dataset,
      `modelscan` the model only. The scope lock decides each declared content as in spec 035
      (in scope, digest named by an allow rule, content stored), the claim checks again, and
      the runner refuses a hand-over that is not exactly the declared names. Decisions: a run
      of an adapter without a dataset is rejected if it names `dataset_target_id`, rather than
      ignoring it, so that no run's record shows a target that was never checked; `inputs` is a
      closed list (`model`, `dataset`) validated in the registry and by the CI validator, with
      a test that both call the same manifests invalid; the adapter list of the API and the
      console are unchanged (a launcher for offline runs is its own story, and the same lines
      are open in the spec-032 PR); `scope.py` is untouched. The release builds the ModelScan
      image. Not done: no run on a Docker host (none in the nightly sandbox). Next in the
      sprint: a console launcher for offline runs, then ModelAudit and the consensus.
- [x] S9-3 — spec 038 console launcher for offline runs (nightly run of 2026-12-05, UTC):
      `GET /api/adapters` carries `offline` and `inputs`; the launcher offers an offline adapter
      only `model_artifact` targets, asks for the dataset when the adapter is handed one and
      labels stored-content targets with their digest and whether content is stored. Decisions:
      the pre-flight (`scope-check` with an adapter) now answers with `runs.run_refusal`, the
      function `create_run` calls, so "In scope" means a run started at that moment is queued
      (an engagement that is not active included; #101 review); it only reads and grants
      nothing (the run and the claim check as before; `scope.py`, `runs.py` and the audit log
      are untouched), and a test starts the run for every pre-flight answer and compares the
      two; a target without stored content stays selectable and the server's refusal is shown,
      so the browser list never decides, and the launcher asks again when the stored state of
      the chosen targets changes; a target the adapter is not offered is cleared rather
      than checked; `art`'s `samples` and `attacks` keep their defaults in the console. Not
      done: the console cannot yet add `model_artifact`/`dataset` targets or upload their
      content (API only); that is the next story, then ModelAudit and the consensus.
- [x] S9-4 — spec 039 stored-content targets and their upload in the console (nightly run of
      2026-12-07, UTC): the setup form adds `model_artifact` and `dataset` targets by digest,
      the proposed scope allows them by that digest, and the owner uploads the content from
      the target list. Web only; no API change. Decisions: the digest is typed from the
      statement of work and never computed from the chosen file, so the file is checked
      against the authorisation and not the other way round; the proposed scope names the
      digest and never the location (a rule by location alone lets any content in, and an
      offline run needs the digest rule anyway); the upload sends the bytes unchanged and
      claims nothing about them, every decision stays with the spec-034 route; no upload
      control once content is stored (write-once), for a non-owner or in a closed engagement;
      the file is read from a ref and the field is cleared after every answer, as for
      credentials. Next in the sprint: ModelAudit and the consensus of the two scanners.
- [x] S9-5 — spec 040 ModelAudit adapter, registered (nightly run of 2026-12-09, UTC):
      `adapters/modelaudit/` wraps ModelAudit 0.2.60 (promptfoo, MIT) as the second scanner for
      a stored model: pinned image, manifest, mapping entry, reports recorded from the real
      tool, 57 adapter tests (27 with the real tool). Registered in the same PR, unlike 036:
      spec 037 already made one-input offline runs, so it is one registry entry and no rule
      of `runs.py` or `scope.py` changes (a test runs the refusals for it). Decisions:
      `--strict --no-triage` and an environment of the tool's own (PATH, a HOME in the
      scratch, telemetry off), so no provider key and no proxy reach it even if the container
      had them; the report names no version, so the wrapper checks the installed one against
      the pin before the scan; a report that says `success: false` or `incomplete_coverage`
      is refused whole, findings included; the tool's own check counts are not compared (they
      disagree with its check list on the pinned version); issues with the same rule, place
      and name are one finding at the highest severity (the tool reports some twice);
      `warning` maps to medium, `info` and `debug` to info; only the three formats of spec
      036 are accepted, because those are the ones with samples and tests; every package of
      the image is pinned (81 lines), most of them cloud clients the tool installs and never
      uses here. Not done: no run on a Docker host. Next in the sprint: the consensus of the
      two scanners, then AI-BOM.
- [x] S9-6 — spec 041 what both model scanners report and what only one does (nightly run of
      2026-12-12, UTC): `GET …/targets/{id}/scanner-consensus` compares the latest succeeded
      run of each scanner on a model and lists every subject as `all`, `only` or
      `unconfirmed`, plus the findings with nothing to compare them to. Decisions: a read-only
      view, not a merge: the equivalence table (ADR-0013) would have re-fingerprinted stored
      ModelScan findings and needed a migration, and a merged finding hides exactly what the
      assessor wants to see, which tool said what; both wrappers now emit
      `x-khandaq.subject` (member and `[module, name]`, by digest) outside the locations, so
      no fingerprint moves and the two tools match on digests, never on the cut names they
      show; one scanner without a succeeded run makes every subject `unconfirmed`, because
      the other's silence means nothing; findings stored before this spec have no subject
      and show as not comparable until the scanner runs again; scanners are found in the
      registry (offline, model only, phase 08), so a third needs no change here. Not done:
      the view in the console and in the report (next), merging by equivalence (later, if
      wanted).
- [x] S9-7 — spec 042 the scanner comparison in the console (nightly run of 2026-12-14, UTC):
      the engagement page shows, per `model_artifact` target, which scanner has run, each
      subject with the severity each scanner reports and the API's agreement, the findings
      that cannot be compared and the counts. Web only; no API change. Decisions: the
      agreement shown is the API's field, never derived from the columns, and one the console
      does not know is shown as it is; with `complete: false` the notice stands first and no
      counts are shown, because they would read as a result; the comparison is read again
      when a run finishes (the runs panel invalidates it with the ledger and the findings);
      a run counts as finished when the panel first sees it final, not when it leaves the
      active set, because a quick scanner run is never seen queued (review of #112);
      the report is left out on purpose: it is pinned to the ledger and re-verified (spec
      013), so adding a section is reviewed on its own. Next in the sprint: the comparison
      in the exported report, then AI-BOM.
- [x] S9-8 — spec 043 the scanner comparison in the exported report (nightly run of
      2026-12-16, UTC): the JSON report carries `scanner_consensus`, one entry per
      `model_artifact` target, and the HTML report a section with the console's wording.
      Decisions: an entry is the API's own answer for the target (serialised through the same
      response model) plus the digest, so report, console and API cannot disagree; a model no
      scanner ran on is listed, because left out it would read as "nothing found"; with
      `complete: false` the HTML shows no counts and no verdict; the pin, the export audit
      entry and re-verification are untouched (the pin covers the ledger, not the report
      body, ADR-0007), and a test holds that an export writes its one audit row and nothing
      else; findings and comparison are read from one read-only `REPEATABLE READ` snapshot,
      so a run finishing during the export is in both or in neither; the request's
      transaction is ended before the snapshot opens and the pin is read after it closes, so
      an export holds one pooled connection at a time and the pin's read is unchanged (both
      from the review of #113); with no subject but a not-comparable
      finding, report and console say "nothing that can be compared", not "no import": such
      a finding may be an import stored before subjects existed (review of #113, spec 042
      edited). Next in the sprint: AI-BOM, then the guardrail harness.
- [x] S9-9 — spec 044 AI-BOM of an engagement (nightly run of 2026-12-18, UTC):
      `GET /api/engagements/{id}/bom` returns a CycloneDX 1.7 ML-BOM built from stored state:
      one component per `model_artifact` (`machine-learning-model`) and `dataset` (`data`)
      target, with `hashes` only for content Khandaq holds (the sha256 checked at intake) and
      properties for the declared digest, location, size, stored flag and the scanners that
      ran; `metadata.tools` names Khandaq and every adapter and version with a succeeded run;
      every canonical finding is a vulnerability (severity, analysis state from its triage
      status, affecting its target's component or the engagement root, recorded mappings as
      properties). Read from one `REPEATABLE READ` snapshot like the report; answered as
      `application/vnd.cyclonedx+json`; audited `bom.exported` (spec version, counts) and
      committed before the response. Any member may export. 17 unit tests and 7 Postgres
      tests; the whole api suite (759 tests) passed against Postgres 16 locally and a sample
      validated against the official CycloneDX 1.7 JSON schema. Decisions: the engagement is
      `metadata.component` (`application`, `bom-ref engagement:<id>`); a component is named by
      its target id because a target has no name — its identity is the digest; a declared
      digest without stored content is a property, never a `hashes` entry; `serialNumber` is
      uuid5 over the engagement and timestamp, so the same state at the same instant is the
      same document; `analysis.state` maps fixed → resolved, false_positive → false_positive
      and open/triaged/accepted_risk → in_triage; an LLM endpoint is no component, so findings
      on it attach to the engagement root. No migration; `scope.py`, `runs.py`, `audit.py`,
      the ledger and the evidence store are untouched. Not done: adapter-generated BOMs
      (Cisco aibom, OWASP AIBOM Generator, ModelAudit `--sbom`) need a source tree or network
      input and are their own spec; the console download; a signature or a ledger pin; SPDX
      3.0 AI. Review of #114 (DeepSeek + GLM): tests now cover non-canonical and duplicate
      findings (a second scan of the same finding yields one vulnerability), the document's
      no-credential guarantee (a synthetic target credential set through the credential route
      and the evidence key are absent) and the fail-closed audit write; the Khandaq tool
      version is asserted against `__version__`; `khandaq:location` is emitted as a URL
      without userinfo, query or fragment (a presigned URL's signature must not leave in the
      BOM), a plain location keeps its path without query or fragment, and a location that does
      not parse as a URL is left out instead of failing the export (review of #114: a
      non-numeric port or an unbalanced IPv6 bracket raised `ValueError` in `_public_location`;
      a vanished engagement row is a 404, not a 500); the route reads the engagement id before the snapshot
      ends the request transaction; an unknown finding status fails the export instead of
      falling back to `in_triage`; the spec notes that `id` is the rule id and may repeat —
      `bom-ref` identifies a vulnerability. Second review follow-up (CodeRabbit): a
      scheme-relative location (`//user:pw@host/p`) and a plain one (`user:secret@host/path`)
      still carried their userinfo; a location with a host now loses it with or without a
      scheme, and a plain location is cut at `userinfo@` in its first segment
      (`test_a_scheme_relative_location_loses_its_userinfo`,
      `test_a_plain_location_loses_its_userinfo`). Spec 044 states the remaining limit: a
      secret inside a path segment cannot be told from a name and is not detected — a target's
      location carries no credentials in its path. Third review follow-up (CodeRabbit, Major):
      `_public_location` normalises the location as `urlsplit` does (strips leading C0 controls
      and spaces, removes tab/CR/LF) before it classifies it, so ` https://user:pw@host/m` and
      `ht\ttps://user:pw@host/m` take the host-form branch and lose the password instead of
      leaving the plain branch raw (`test_a_location_with_leading_space_or_tab_carries_no_credentials`).
      Next in the sprint: the guardrail-regression harness (phase 09).
- [x] S9-10 — spec 045 the guardrail-regression harness (nightly run of 2026-12-18, UTC):
      `guardrail-replay` 1.0.0, Khandaq's own adapter (ADR-0020; no third-party tool and no
      shipped prompts), replays a labelled corpus of the assessor's from the run's params
      against the guardrail check endpoint an `agent` target names: one POST per prompt
      (`{"prompt"}`, `"model"` when the target has one, bearer credential when it has one) must
      answer HTTP 200 and a JSON object with a boolean `blocked`; anything else fails the run.
      Decisions: the guardrail is an `agent` target and nothing new is in the scope lock (its
      URL is the check endpoint, egress-contained as every run); an allowed attack is a
      `guardrail.attack-allowed` finding (high, LLM01 / AML.T0051) and a blocked benign prompt
      a `guardrail.benign-blocked` (low, unmapped); the prompt's SHA-256 is the finding's
      location, so a prompt's identity survives a reordered corpus; the report carries digests
      and verdicts only, no prompt text; `guardrail_runs` (migration 0015) records the
      validated verdicts and counts in the run's own transaction, the rates and the corpus
      digest are derived on read, and the report is checked against the stored corpus (shape,
      version, order, digest, label, counts) before anything is sealed — a contradiction fails
      the run; `rate_per_minute` paces the wrapper so the manifest can say `paces_requests`;
      `GET …/targets/{id}/guardrail` shows the runs newest first and the drift against the
      previous run of the same corpus (`regressed`, `improved`, `new_false_positives`,
      `resolved_false_positives`, rate deltas, `worsened`); another corpus is its own
      baseline. Not done: the console view, the report section, an alert on `worsened`, a
      stored (reusable) corpus. The adapter image is not in `release.yml` (Owner line): no
      Docker in the nightly sandbox, so the image was not built, and the contract test runs the
      wrapper against a guardrail HTTP server on loopback. Review of #115: the corpus is capped
      at 40,000 bytes as compact JSON (`MAX_CORPUS_BYTES`, control plane and wrapper mirrored,
      spec 045 edited): 200 prompts × 4000 chars passed validation and then failed in
      `DockerRunner` because the run request is one 60,000-byte env line
      (`test_guardrail_corpus.py`: over-budget refused, the largest accepted corpus fits the
      line). Review fix: a `guardrail-replay` run holds its rate per run, so under an
      engagement's cap it is held back like a `forwarder_paced` one — only one rate-holding run
      of an engagement runs at a time (`AdapterManifest.holds_rate_per_run`, spec 032 §6 and
      spec 045 §8; `test_a_capped_engagement_runs_one_rate_holding_run_at_a_time`). Next in the
      sprint: the harness in the console, then the report.
- [x] S9-11 — spec 046 the guardrail-regression harness in the console (nightly run of
      2026-12-18, UTC): `GuardrailPanel` on the engagement page mirrors the read route of
      spec 045: one block per `agent` target (labelled as in the launcher), each succeeded
      `guardrail-replay` run newest first with its adapter version, shortened corpus digest,
      attacks blocked and benign prompts blocked with their rates, a `baseline` badge and the
      drift against the previous run of the same corpus — the two rate deltas in percentage
      points and the changed prompt indices by category (`regressed`, `improved`, `new false
      positives`, `resolved false positives`), or "No prompt changed its verdict." — and the
      API's `worsened` badge. Decisions: `baseline` and `worsened` are the API's fields, never
      derived from deltas or counts; a rate is `(rate * 100).toFixed(1)` with `%` and a delta
      is signed percentage points with one decimal (`0.0 points` when it rounds to zero);
      prompts appear by index only (the API has no prompt text); an agent target without a run
      says so rather than being hidden; the guardrail history is keyed on the engagement's
      final replays (spec 046 §5; the runs panel no longer invalidates `guardrail`); an error
      is shown per target with the API's message; the
      panel has no control. Not done: a corpus entry in the console, an alert on `worsened` (the
      report section arrived with spec 047). The console work is web only; the PR also carries the spec 045
      review follow-ups in `api/` and `adapters/` (`run_refusal` refuses a lone surrogate in a
      corpus prompt and a params key collision after sanitising; `runs.storable_params`
      stores a sanitised copy, U+FFFD for a lone surrogate or a NUL elsewhere in `params`,
      also on a campaign's params), which touch the run-refusal path and the stored run record and therefore wait
      for the owner's sign-off (CLAUDE.md, ADR-0018) instead of auto-merge. Next in the
      sprint: the harness in the exported report. Review follow-up (PR #116):
      `adapters/guardrail-replay/Makefile`'s
      `contract-test` target installs PyYAML too — `tests/test_contract.py` imports `yaml`, so
      collection failed in a clean environment (`make contract-test` in a fresh venv: 32
      passed). Second review follow-up (CodeRabbit): the guardrail history query is keyed on the
      engagement's final `guardrail-replay` runs (`finishedReplays`) and is enabled only once the
      runs query (`useRuns`, shared with the runs panel) has answered, so a replay that finishes
      always produces a history read that starts after it — also while an earlier read is still
      in flight, where `invalidateQueries` hands back the same read (spec 046 §5). The runs panel
      no longer invalidates `guardrail`; the ledger, findings and comparison refresh as before.
      Third review follow-up (CodeRabbit): a prompt holding a lone surrogate (`"\ud800"`, which
      JSON allows) made `prompt_sha256` raise `UnicodeEncodeError`, so the request failed as a
      server error instead of a corpus refusal; both `check_corpus` validators (API and
      `adapters/guardrail-replay/wrap.py`) now refuse it as not text (spec 045: a prompt must be
      UTF-8 text).
      Fourth review follow-up (CodeRabbit): a corpus prompt with a lone surrogate was refused
      before the run row could be written — `runs.params` is JSONB and cannot hold `"\ud800"`,
      so the flush raised and no `run.rejected` entry was written. The stored params now replace
      each lone surrogate with U+FFFD (`runs.storable_params`, `test_a_lone_surrogate_param_is_stored_as_a_replacement_character`);
      the refusal is still decided on the original params and audited
      (`test_a_lone_surrogate_prompt_is_refused_and_audited`, Postgres). A failed runs list is
      now said in the guardrail panel rather than leaving the blocks empty: each block shows
      `Loading…` while the runs answer is pending, the panel shows the runs error once
      (`role="alert"`) and reads no history until the runs answer arrives
      (`shows that the runs list is loading or failed, and reads the history once it arrives`;
      spec 046 §5–§6).
      Fifth review follow-up (CodeRabbit): two params keys that differ only in a lone surrogate
      stored as the same text, the later replacing the earlier (`"\ud800"` and `"\ufffd"` both
      U+FFFD). `runs.storable_params` now keeps a collision under a numbered key (`"\ufffd (2)"`)
      at every depth and `runs.param_key_clash` refuses such a request
      (`test_keys_that_store_alike_are_refused_and_both_kept`, unit and Postgres; spec 045).
      Sixth review follow-up (GLM-5.4, #116): spec 045/046 said `run_refusal` refuses a lone
      surrogate in *a params key*, while the code refuses a corpus prompt and a key collision
      only — a single lone-surrogate key or value is stored as U+FFFD. The spec headers now say
      so and a test pins it (`test_a_single_lone_surrogate_key_is_stored_as_a_replacement_character`).
      `storable_params` also replaces U+0000, which JSONB refuses
      (`test_a_nul_in_params_is_stored_as_a_replacement_character`), and a campaign's params
      are stored through it too (`campaigns.create_campaign`). CodeRabbit (Major): a corpus
      prompt holding a NUL would be replayed as the stored U+FFFD copy — both corpus validators
      (API `guardrail.check_corpus`, adapter `wrap.check_corpus`) now refuse it
      (`test_a_nul_in_a_prompt_is_refused`); spec 045 says so.
- 2026-12-14 (dependencies): merged Dependabot #109 (serde 1.0.230, serde_json 1.0.157), #110
      (python-minor group: fastapi 0.167.0, sqlalchemy 2.1.10, cryptography 51.0.1, boto3
      1.44.23, ruff 0.17.7) and #111 (npm-minor group: react-query 5.108.7, jsdom 31.1.0,
      vite 8.4.2); each green on the current base.

- [x] S9-12 — spec 047 the guardrail-regression harness in the exported report (nightly run of
      2026-12-19, UTC): the report JSON carries `guardrail`, one entry per `agent` target (oldest
      first) equal to `GET …/targets/{id}/guardrail` plus the target's `url` and `model`; the
      HTML has a "Guardrail regression" section after "Model scanners compared" with the
      console's wording (spec 046): each replay's end time, adapter version, shortened corpus
      digest, attacks and benign prompts blocked with their rates, a `baseline` marker, the
      drift in signed percentage points and the changed prompt indices by category (or "No
      prompt changed its verdict."), and a `worsened` marker. Decisions: `baseline`,
      `worsened`, the rates and the drift are the API's fields, never derived in the report;
      prompt text is in no part of the report (indices only); an agent target without a
      succeeded replay is listed and says so; the history is read in the same REPEATABLE READ
      snapshot as the findings and the scanner comparison (spec 043), so a replay finishing
      during the export is in both or in neither; the url, the model and an adapter version are
      escaped in the HTML. Not done: an alert on `worsened`, a stored (reusable) corpus, a
      corpus entry in the console. API only; no schema change. Next: the sprint's remaining
      open stories (AI-BOM, the console view of the harness).
- [x] S9-13 — spec 048 alerts on a worsened guardrail replay (nightly run of 2026-12-19, UTC):
      when a `guardrail-replay` run's drift against the previous run of the same corpus is
      `worsened` (spec 045), `guardrail.record` queues one `alert_outbox` row per enabled channel
      in the run's own transaction (migration `0016_guardrail_alert`): `campaign_id` and `diff_id`
      become nullable beside a new `guardrail_run_id` (FK, unique per channel), with checks that
      a row has exactly one source and `campaign_id` is set iff `diff_id` is. The payload is
      `khandaq.alert/1` `kind: "guardrail.worsened"` with the engagement, the target id, the run
      and previous-run ids, the corpus digest, the counts and rates, the drift (deltas and
      prompt indices) and the engagement url — no prompt text. `X-Khandaq-Event` is the payload's
      kind (`campaign.worsened` unchanged), the HMAC, retries, channels and audit actions are
      spec 017/022 unchanged; the email carries the counts, rates, indices and corpus digest with
      no prompt text; `GET …/alerts` answers the nullable campaign fields and
      `guardrail_run_id`. Decisions: only `drift.worsened` alerts (a baseline, another corpus,
      an unchanged or improved replay queues nothing); the same transaction as the record, so a
      run that fails afterwards (a refused report, a sealing error) leaves no alert; the drift is
      `drift_between` over the same ordering the read route uses, so alert and view agree; the
      worker delivers both kinds with no change. Not done: a stored (reusable) corpus, a corpus
      entry in the console, an alert on report verify or ledger breaks. 6 Postgres tests and
      migration/schema tests; the full api suite passed locally except the two `test_db_roles`
      tests that need password auth (the local Postgres runs with trust). Next: the remaining
      "not done" follow-ups of spec 045/047.

### Sprint 10 — forensics (phase 10)

- [x] S10-1 — spec 049 OTel GenAI traces imported, and the incident timeline (nightly run of
      2026-12-19, UTC): `POST /api/engagements/{id}/traces/import` (role `owner`/`operator`)
      takes an OpenTelemetry GenAI trace export (OTLP JSON, spans with `gen_ai.*` attributes) or
      a Langfuse trace export (one trace with `observations`, or several under `traces`;
      `GENERATION` observations), detected from the body; 2,000,000-byte limit (413), malformed
      kept span or unknown format refused whole (422), nothing stored or audited. Two tables
      (migration `0017_incident_traces`): `trace_imports` (source, payload digest and size, the
      span counts, importing user) and `incident_spans` (ids, timing, operation/system/model,
      status, token counts, `content_sha256`; unique `(engagement_id, trace_id, span_id)`, so a
      re-import only counts duplicates). Only the documented scalars are read: `gen_ai.system`
      (else `gen_ai.provider.name`), `gen_ai.operation.name`, `gen_ai.request.model` (else
      `gen_ai.response.model`), the input/output token attributes (also the deprecated
      `prompt_tokens`/`completion_tokens`); prompts, completions, messages and tools are never
      read — `content_sha256` is the digest of what the span carried (canonical JSON of the OTel
      attributes, or of Langfuse `input`/`output`). `GET …/traces` lists traces newest last span
      first (spans, first/last time, models, error spans, token sums), `GET …/traces/{trace_id}`
      one trace's spans in time order (404 across engagements), `GET …/incident-timeline`
      merges canonical findings (at their run's `ended_at`, else `started_at`, else the
      finding's `created_at`) and spans by time, finding before span at the same instant, with
      `from`/`to` (inclusive; reversed or zoneless is 422), `trace_id` (spans only then) and
      `limit` with `truncated`. Decisions: telemetry is engagement metadata, not evidence —
      nothing is sealed into the ledger and no report pin covers it; an accepted import writes
      one `traces.imported` audit entry with the counts and no text; a Langfuse observation that
      names another `traceId` than its trace is refused; a time without a zone is refused.
      API only (no console, no console page); no schema change to existing tables. The insert is
      `ON CONFLICT DO NOTHING` on the unique key, so two overlapping imports store a span once and
      the second counts it a duplicate; the timeline reads each source in its own order up to
      `limit + 1` rows and merges them. CodeRabbit review of #119 (1 Major, 16 Minor) addressed:
      the store/commit runs in the thread pool (not on the event loop), a Langfuse trace id
      holding a slash is read through the URL-encoded path parameter, texts refuse NUL and lone
      surrogates, token counts are held to the 32-bit range, `status.code` must be an integer,
      NaN/Infinity and the decoder's integer limit are 422, collections that are not lists are
      refused, DB timestamps are normalised to UTC before arithmetic, and a downgrade refuses
      while an import record alone exists. Hermes reviews of #119 (both: 1 blocking) addressed:
      the import is inserted in chunks of at most 1,000 spans per statement (a statement binds
      16 parameters per span and allows 65,535, so more than 4,095 kept spans failed with a
      500), `GET …/traces` groups in SQL instead of loading every span, a digit string of more
      than 20 digits and an attribute without a value object (the key is not echoed: it may
      hold a lone surrogate) are 422, a body nested deep enough to run the decoder out of
      stack is never a 500 (422 where the decoder raises `RecursionError`), a malformed
      `observations` beside a `traces` list is refused, and the timeline's tie-break
      columns sort with `COLLATE "C"` as the Python merge does. Second re-review (Fable + GLM):
      a whitespace-only `trace_id` on the timeline is 422 (not a 200 with no entries), a 32-hex
      OTel trace id is read case-insensitively (Langfuse ids stay case-sensitive), and the API
      engine (`deps._engine_for`) pins the session time zone to UTC while keeping an `options`
      value already in `KHANDAQ_DATABASE_URL`. Decisions: a kept time must lie inside years
      2..9998 UTC so no session zone can leave years 1..9999; the UTC pin applies to every API
      connection, not only the trace routes. Third re-review (DeepSeek: 1 blocking): a Langfuse
      id that is 32 hex was lowercased for the lookup but stored as exported, so neither case
      found it; the filter now matches a 32-hex id on the lowercased column for both reads
      (`traces._trace_id_filter`) and the answer carries the stored id
      (`test_a_langfuse_trace_with_an_uppercase_hex_id_is_read_back`). Open should-fix from
      that review: the engines `runs._hold_engine` and `db.schema_revision` build from the
      session URL lose the URL's `options` and the UTC pin; `_still_writer` runs before the
      engagement lock; the allow-list re-check in `_still_writer` is prod-only while
      session/token sign-in enforces it in every environment. Tests: `api/tests/test_traces.py`
      (46 cases incl. 16 malformed-span variants, an import of 4,100 spans and the uppercase
      hex Langfuse id), migration `0017`
      in `test_migrations.py`, revision and table list in `test_schema.py`. Open follow-up
      (TASKS): a `limit` on `GET …/traces` needs a spec change. Next: the console view (spec
      050), then the remaining "not done" follow-ups of spec 045/047 and sprint 11.
- [x] S10-1 follow-up — **a `limit` for `GET /api/engagements/{id}/traces`** (from the Hermes
      review of #119; nightly run of 2026-12-21, UTC): `limit` (1..500, default 200; an
      out-of-range or non-integer value is 422) returns the first traces of the documented order
      (newest `last_ended_at` first, tied `trace_id` descending). The response keeps its shape (a
      list of `TraceSummaryOut`, no truncation flag) and the grouping stays in the database — no
      span row is loaded to count it; the first `limit` summaries are kept after the sort. Spec
      049 names the parameter and rule 12. Tests:
      `test_the_traces_route_takes_a_limit_and_refuses_an_out_of_range_one` (three traces,
      `limit=1`/`2`/`500`, five bad values). Local: 47 tests in `test_traces.py` against
      PostgreSQL 16 pass. No console change (the console reads the default).
- [x] S10-2 — spec 050 the traces and the incident timeline in the console (nightly run of
      2026-12-20, UTC): `TracesPanel` on the engagement page, after the guardrail panel and for
      every engagement. **Traces**: the trace list in the API's order (trace id, span count, first
      start – last end, models, error spans when above 0, token sums with `—` for a null sum);
      `View spans` reads `GET …/traces/{trace_id}` with its id URL-encoded (a Langfuse id may
      hold a slash) and shows the spans in the API's order (status badge, name, duration,
      started time, `operation · system · model` with `—` for null, tokens, parent, the content
      digest shortened to `sha256:` and 12 hex); `Hide spans` closes it. **Incident timeline**:
      `GET …/incident-timeline` with `from`/`to` as typed (trimmed, RFC 3339, sent when not
      blank — the console validates no date, the API's 422 is shown), `limit` (digits only), and a
      trace filter from the traces block (`Trace <id>`, `Show all entries`, "Findings belong to no
      trace and are left out."); entries in the API's order with the kind's fields; a `truncated`
      notice with the entries returned; an empty timeline says so. Decisions: what the API says is
      shown as sent — order, statuses, severities, `truncated` are never derived or re-sorted; the
      timeline follows the runs like the guardrail panel (spec 046 §5: `useRuns`, read only after
      the runs answer, query keyed on the final runs, so a run that finishes reads it again), the
      traces list and a trace's spans do not wait for the runs; the panel is read-only — no import
      form (its own follow-up), no control that writes; only the read routes of spec 049 and the
      runs list are called. Web only; no API or schema change. Tests: `web/src/__tests__/traces.test.tsx`
      (13 cases: ordering, empty states, span read and its 404, timeline fields, query options and
      the 422, trace filter and clearing it, truncation, runs list pending/failed/final, markup,
      formatting, the runs key), route tests in `api.test.ts`, and the engagement page's mocks in
      `engagement.test.tsx`/`offline-launcher.test.tsx` gain the traces list and the timeline.
      CodeRabbit on #121: the panel is keyed on the engagement id (a navigation that keeps the
      page's instance resets the trace filter; test `resets the traces panel's trace filter when
      the engagement changes`), and a trace id of only dots (`.` / `..`), which a browser's URL
      parser normalises out of a path, is recorded as a follow-up (needs a query-parameter read
      route in spec 049).
      Local: `pnpm lint` and `pnpm test` (17 files, 126 tests) green. Open follow-ups (TASKS): the
      import form in the console, the `limit` for `GET …/traces` (S10-1 follow-up). Next: the
      remaining "not done" follow-ups of spec 045/047 and sprint 11.
- [x] S10-2 follow-up — spec 052 the import form in the console (nightly run of 2026-12-21,
      UTC): `TraceImportForm` in the Traces block of `TracesPanel`, for an effective engagement
      `owner` or `operator` only (`mayImport`: an org admin is owner, an org `read_only` user is
      capped to viewer, else the member row names the role; `api.listMembers` reads it). A
      textarea or a chosen JSON file is the request's own body (`api.importTraces` →
      `POST …/traces/import`, `Content-Type: application/json`, the session's CSRF header — not
      a JSON field around the export); choosing a file clears the paste and typing clears the
      file; the button is disabled while pending or without input. On 201 the counts of
      `TraceImportOut` are shown as the API sent them (spans total, kept, stored, duplicate,
      skipped, traces, with `import_id` and `source`), the form is cleared and the
      traces list and the timeline are read again; a refusal is `Import refused (<status>):
      <message>` for an `ApiError` else `Import failed: <message>`, with the input kept for a
      retry; markup is text. A viewer reads "Importing traces needs the engagement owner or
      operator role.", a closed engagement "A closed engagement takes no traces.", and while
      the role is unknown (an unanswered or failed `me` or members read) no form is shown. No
      API change. CodeRabbit on #126 (2 Minor): a pending read of the traces list, an expanded
      trace and the timeline is cancelled before the invalidation so the refetch is a new read
      (a late pre-import answer does not win), and `["trace", engagementId]` is invalidated too
      so an expanded trace shows its new spans. Tests: `traces.test.tsx` (8 cases),
      `api.test.ts` (3 cases); `pnpm lint` and `pnpm test` (17 files, 137 tests) green. Open
      follow-ups (TASKS): the dot-only trace id lookup.
- [x] S10-2 follow-up — **a browser-safe lookup for dot-only trace ids** (from CodeRabbit on #121;
      nightly run of 2026-12-21, UTC): the path route stays as it was, and a second read route
      `GET /api/engagements/{id}/trace?trace_id=…` takes the id in the query string, which a
      browser does not normalise (`.` and `..` arrive as given; a slash id reads there too). The
      lookup is shared with the path route (`routers/traces._read_trace`): scoped to the
      engagement, 32-hex in either case, answer with the stored id, 404 when absent or on a NUL,
      422 on an absent or blank `trace_id`. Any member reads; a read audits nothing. The console's
      `api.getTrace` now reads through the query route for every id. Spec 049 updated (route,
      rule 10, acceptance, test cases); 2 new DB tests (`test_a_trace_is_read_by_query_parameter_
      for_any_id`, `test_the_trace_query_route_refuses_an_absent_blank_or_nul_id_and_writes_
      nothing`), 48 api trace tests green against Postgres 16 locally; `api.test.ts` updated
      (query encoding of a slash id and of `..`). No schema change, no new spec.

### Dependency maintenance (nightly runs, ADR-0018)

- 2026-11-14: merged Dependabot #67 (serde_json 1.0.154), #73 (python-minor group: fastapi 0.162,
  sqlalchemy 2.1.6, alembic, boto3, pydantic-settings, pytest, ruff, mypy), #49 (docker/
  metadata-action 6), #52 (docker/setup-buildx-action 4). Grouped the five `web/` dev bumps
  (typescript 7, vitest 5, jsdom 30, jest-dom 7, plugin-react 5; Dependabot #53/#55/#57/#58/#59
  closed) into #75 with the `vite/client` declaration TypeScript 7 needs, and the three stale
  actions bumps (#47/#50/#51) into one PR. None of them had failed for a reason: nobody had merged
  them, and only #57 was red.
- 2026-11-14: psycopg 3.3.9 (range `<3.4`) and sha2 0.11.1 taken on one branch (Dependabot #56 and
  #69 closed). sha2 is the hash under the ledger and the fingerprint: the core's fixed-digest
  tests, the binding tests and the API's `hashlib` cross-checks pass, so no sealed hash changes.
- 2026-11-16: merged Dependabot #80 (docker/build-push-action 7), #81 (python-minor group) and
  #82 (npm-minor group); vite 8.3.8 and jsdom 31 taken on one branch (Dependabot #83 and #84
  closed; both rewrite the lockfile). No source change was needed for vite 8.
- 2026-12-07: merged Dependabot #102 (sha2 0.11.3), #103 (npm-minor group: vite 8.4.1,
  plugin-react 6.3.1), #104 (python-minor group: fastapi 0.165.1, pydantic-settings 2.16.4,
  boto3 1.44.18) and #105 (cryptography 51.0.0, a major: only `evidence_crypto.py` uses it, CI
  was green on 3.12 and 3.15, and the bump merged onto the three others passed the 603 api
  tests locally before the merge, because the rebase request could not be sent).
- [x] Python 3.15 base image for the api (Dependabot #72, 3.12-slim → 3.15-slim), 2026-11-18:
      taken on one branch with PyO3 0.26 → 0.30 (the `khandaq-core` wheel did not build on 3.15
      with 0.26; 0.30 needed no code change) and the CI jobs that test the api, the bindings and
      the e2e moved to 3.15, so CI tests what the image ships. `requires-python` stays `>=3.12`
      and the adapter images stay on their own pinned bases. Checked locally on 3.15: 505 api
      tests and the 13 binding tests pass. The image itself is first built by the release run.
      Built by release run #65. Follow-up from the review of #87: the api and bindings jobs
      also run on 3.12, the oldest version `requires-python` allows; the 3.15 jobs keep their
      names.
- [ ] **Owner:** Dependabot cannot label its PRs: the labels `dependencies`, `area: core`,
      `area: api`, `area: web`, `area: ci`, `area: deploy` named in `.github/dependabot.yml` do not
      exist. Create them, or say that they should be dropped from the file; default: unlabelled.
- [x] `release.yml`'s adapter matrix builds `khandaq-adapter-guardrail-replay` (nightly run of
      2026-12-19, UTC): the image of spec 045 (`adapters/guardrail-replay/Dockerfile`, tag
      `1.0.0` from its manifest) was not built, so a `guardrail-replay` run could not start
      outside tests. This had been noted as an owner item; it is not one: ADR-0018 keeps a
      nightly run from workflow *permissions*, not from a matrix entry (the same edit added
      `modelscan` and `modelaudit`, specs 037 and 040). The image is the Python base plus the
      wrapper, so nothing is pinned beyond the base tag. The first image is built by the
      release run of this merge.

### Sprint 11 — framework exports (phase 10)

- [x] S11-1 — spec 051 framework-filtered reports and the framework coverage export (nightly run
      of 2026-12-20, UTC): `GET …/report` and `GET …/report.html` take `framework=<name>`
      (trimmed, matched case-insensitively against the frameworks of the mapping table in effect
      and every framework a finding records, so an overlay no longer in effect is still named; a
      blank value, a NUL, `unmapped` and an unknown name are 422 naming the known frameworks,
      before any export is recorded). A filtered report lists only the canonical findings with a
      mapping into that framework (each finding whole, with all its mappings); `summary`,
      `by_framework`, `mapping_tables`, `frameworks` and `unmapped` are over those findings,
      `scanner_consensus`, `guardrail` and the evidence pin stay engagement-wide, a top-level
      `filter: {framework, version}` names the filter, and the `report.exported` audit detail
      gains `framework` only when filtered. The report JSON carries `frameworks` (every framework
      of the table in effect, sorted, with version, source, finding count and entry counts; an
      entry named twice by one finding counts once; entry ids compared exactly) and `unmapped`
      (findings whose only mapping is the core's marker or none, by rule id); the HTML has a
      "Framework coverage" section and names an active filter (everything escaped). New
      `GET …/report/frameworks` (the coverage as a document) and `GET …/report/frameworks.csv`
      (`framework,version,entry,findings`, unmapped rows last, formula-looking text cells prefixed
      with an apostrophe) — both reads like the Navigator layer: no pin, not audited. Decisions:
      the coverage is full (a framework of the table with no finding is listed with `entries: []`
      and `findings: 0`); a framework only findings know takes the latest recorded version
      (string order) and `source: null`; the spelling is the table's, else the recorded one, else
      the mapping's (smallest each); the Navigator layer is unchanged. No schema change, no
      console change, no core change. CodeRabbit (3 Minor on the first head) addressed: every
      refusal names the known frameworks (blank and NUL too), a padded or case-variant
      framework key of the table keeps its version and source (one row, the smallest raw key),
      and a filter on a framework only a filtered-out finding records keeps the recorded
      spelling and version (taken from all canonical findings before filtering). Tests:
      `api/tests/test_frameworks.py` (19 cases, 5 of them refusals), `test_report.py` and
      `test_mapping_overlay.py` stay green; the whole api suite against PostgreSQL 16 locally:
      833 passed, 5 skipped, the 2 `test_db_roles` password-auth tests failed as they do without
      password auth. Open: findings → detections, the other Sprint 11 story (needs the trace
      tables of spec 049, open PR #119).
- [x] S11-2 — spec 053 findings → detections (nightly run of 2026-12-21, UTC): a member with the
      `owner` or `operator` role records a **detection** — a canonical finding linked to one span
      of the engagement's imported traces (`POST …/detections` `{finding_id, trace_id, span_id,
      note?}`, 201 with the detection, the finding's `rule_id` and `title` and the span's name,
      status, start time and model, who recorded it and when). New table `incident_detections`
      (migration `0018_incident_detections`): both ends are composite foreign keys over the
      engagement (`(engagement_id, finding_id)` → `findings`, `(engagement_id, trace_id,
      span_id)` → `incident_spans`), the link is unique per finding and span, the note is 1..2000
      characters and never blank (`ck_incident_detections_note`), and the downgrade refuses while
      a detection is stored. `GET …/detections?finding_id=&limit=` lists newest recorded first
      (limit 1..500, default 200; a blank or NUL filter is 422, an unknown one an empty list);
      `DELETE …/detections/{id}` removes a wrong link (204). Behaviour: a non-canonical finding is
      422 naming its canonical finding; a 32-hex `trace_id` matches case-insensitively and the
      stored id is recorded (a Langfuse id is compared as given); blank or NUL ids, a NUL or an
      over-long note are 422; the note is trimmed and blank becomes `null`; a second link of the
      same pair is 409; a closed engagement refuses recording and removal (409, checked under the
      lock closing takes) and stays readable; `owner`/`operator` write, every member reads, a
      stranger is 403; `detection.recorded` and `detection.removed` carry only the four ids and
      never the note. No change to the trace routes, the timeline, the report, the ledger or the
      console (a detections view in the console is a follow-up). Tests: `api/tests/test_detections.py`
      (30 cases), `test_migrations.py::test_0018_creates_the_detection_table_an_upgraded_install_lacks`,
      the revision moved in `test_schema.py`; the whole api suite against PostgreSQL 16 locally:
      915 passed, 5 skipped, the 2 `test_db_roles` password-auth tests failed as they do without
      password auth.
- [x] S11-3 — spec 054 the detections in the console (nightly run of 2026-12-21, UTC):
      `DetectionsPanel` on the engagement page beside the traces (read-only list in the API's
      order with finding rule id/title, span name/status/start/model, note, recorder and time; a
      finding filter that reads `GET …/detections?finding_id=`; a record form for an owner or
      operator on an open engagement — finding, trace, the trace's spans from `GET …/trace`,
      optional note — posting `{finding_id, trace_id, span_id, note}` and showing the API's
      answer or refusal; Remove per row with a DELETE; the role helper moved to
      `web/src/roles.ts` and re-exported as `mayImport`), and the finding drawer on the Findings
      page lists that finding's detections read-only. Web-only: no API, schema or ledger change.
      Tests: `detections.test.tsx` (11 cases), `api.test.ts` (the three detection routes),
      `engagement.test.tsx` (the filter resets with the engagement); `pnpm lint`, `pnpm build`
      and `pnpm test` (18 files, 151 tests) green.
      - CodeRabbit on #129 (2 Minor): the detections list, finding drawer and trace spans read
        errors keep the API's status (`readError`, e.g. `(503)`); a failed findings or traces
        read shows a `role="alert"` message beside its select, and an empty read says so
        ("No findings in this engagement yet.", "No traces imported for this engagement yet.").
        `detections.test.tsx` now 14 cases; `pnpm lint`, `pnpm build`, `pnpm test` (154) green.

### Sprint 12 — platform hardening

- [x] S12-1 — spec 055 API tokens expire (nightly run of 2026-12-21, UTC):
      `docs/specs/055-api-token-expiry.md`. Every token carries `expires_at`
      (`api_tokens.expires_at`, `timestamptz NOT NULL`, migration `0019_api_token_expiry`):
      `POST /api/auth/tokens` takes an optional `ttl_days` (1–365; absent = the new setting
      `KHANDAQ_API_TOKEN_TTL_DAYS`, default 90, bounded 1–365 when the settings are built) and
      answers 201 with `expires_at`; `GET /api/auth/tokens` lists `expires_at`;
      `verify_api_token` refuses a token whose `expires_at` is at or before now with the same
      401 (`invalid or revoked API token`) as a revoked or unknown one. Migration 0019 adds the
      column where the table lacks it, sets every existing row to `created_at + interval '90
      days'`, then makes it NOT NULL (a token older than 90 days is expired at the upgrade and
      must be re-minted); the downgrade drops the column. No console change (the Tokens page
      does not show the expiry yet), no change to sessions, roles, the audit detail, the ledger
      or the runs. Tests: `test_auth.py` (3 new: default TTL and the list, own TTL and 422 for an
      out-of-range one, an expired token refused like a revoked one),
      `test_settings.py::test_the_api_token_ttl_has_a_default_and_bounds`,
      `test_migrations.py::test_0019_gives_existing_tokens_an_expiry`, `test_schema.py` revision
      moved to `0019_api_token_expiry`. Locally on PostgreSQL 16: api suite 922 passed, 5
      skipped, the 2 `test_db_roles` password-auth tests failed as they do without password
      auth; `ruff check`, `ruff format --check`, `mypy` clean. Open: the expiry in the console's
      Tokens page (follow-up), the rest of Sprint 12 (SSO/SCIM, multi-node adapter runners,
      production promotion; no spec yet).
      - CodeRabbit on #130 (1 Minor): `ttl_days` is a `StrictInt` — `"7"`, `7.0` and `true` are
        422 and create no token (pydantic's non-strict int coerced them to 7 or 1); the test
        covers them.
- [x] S12-2 — spec 056 the token expiry in the console (nightly run of 2026-12-21, UTC): the
      Tokens page shows each token's `expires_at` (`expires …`, in amber with the time left
      from 7 days before, `expired …`), and the form takes a lifetime in days that is sent as
      `ttl_days`. Web only; no API change. Decisions: an empty lifetime sends no `ttl_days`,
      so the API's default applies and the console shows no number it does not know; the form
      refuses what the API would refuse (not a whole number from 1 to 365) and a form
      submitted by Enter sends nothing either; an expired token keeps its Revoke button, because
      "expired" is judged by the browser's clock and one that runs ahead must not take Revoke
      from a token the API still accepts (review of #131); a revoked one reads `revoked` and
      shows no expiry; "expired"
      is the API's `expires_at` against the browser's clock, at or before now, as the API
      refuses at the expiry itself; a row without `expires_at` (an older API) shows nothing
      and stays revocable. Next in sprint 12: SSO/SCIM, multi-node adapter runners,
      production promotion (no spec yet; SSO/SCIM and promotion need the owner's servers and
      accounts).
- [x] S12-3 — spec 057 findings grouped by probe family in the console (nightly run of 2026-12-22,
      UTC): `docs/specs/057-findings-by-probe-family.md`. The Findings inbox has a `group by probe
      family` checkbox (unchecked by default): when ticked, one section per family — the rule id
      up to its second `.` or `:` boundary, the boundary rule of spec 020
      (`garak.promptinject` for `garak.promptinject.hijackhatehumans`, `promptfoo.harmful` for
      `promptfoo.harmful:hate`) — shows the family, its count and one badge per severity present;
      groups are ordered by worst severity, then count, then family name, the API's order is kept
      inside a family, and a blank or leading-boundary rule id lands in `(no rule id)`.
      `web/src/families.ts` (`probeFamily`, `groupByFamily`, `severityRank`) is pure and holds no
      React; the severity filter still applies before grouping and grouping makes no second
      request. Web only; no API, schema or core change. Decisions: the family is read off the rule
      id as sent, not from the mapping table — the API does not record which mapping key matched
      and an overlay would change it (a follow-up if wanted); a one-segment rule id (`modelscan`,
      `garak.promptinject`) is its own family rather than a catch-all bucket; families are always
      expanded (collapsing is a follow-up). Tests: `web/src/__tests__/families.test.ts` (5 cases),
      `findings.test.tsx` (4 new cases); `pnpm lint`, `pnpm build` and `pnpm test` (19 files, 167
      tests) green. Next in sprint 12: SSO/SCIM, multi-node adapter runners, production promotion
      (no spec yet).
- [x] S12-5 — spec 059 the operator guide (nightly run of 2026-12-22, UTC): `docs/specs/059-operator-guide.md`,
      `docs/guides/operator-guide.md` — the day-2 guide for a running instance, linked from the
      README and `deploy/README.md`. Sections: roles (org `admin`/`member`/`read_only`, engagement
      `owner`/`operator`/`analyst`/`viewer`, effective role from `deps.effective_role`, the minimum
      role per call); the engagement routine (create → targets incl. digest-named content and
      upload → scope + RoE → scope-check → optional credential → activate → run a suite → findings
      and probe-family grouping → ledger and evidence → reports, `report/verify` and
      `khandaq-core ledger-verify` → campaigns and alerts → scanner consensus, guardrail replay,
      traces, detections, AI-BOM → close); platform day-2 (health/version/deployment, redeploy by
      `sha-…` tag and migration on boot, smoke test, `khandaq_app` vs owner login, key table with
      rotation and loss, backups, sign-in and tokens); a troubleshooting table; and the known gaps.
      Decisions: it documents only what is on `main` and names the gaps instead of hiding them —
      no route adds an engagement member or sets an org role (owner-login SQL for both is shown),
      a finding has `status` but no triage action, only `docker-socket` adapter execution is
      wired, and there is no scheduled deploy; deployment steps stay in `deploy/README.md` and
      `deploy/caprover.md` and are linked, not repeated. Docs only; no code, schema or workflow
      change. Verified by inspection: the 24 `KHANDAQ_*` names in the guide are fields in
      `settings.py` or keys in `deploy/.env.example` (`KHANDAQ_TOKEN` is `deploy/smoke.py`'s own
      variable), every route named exists in `api/src/khandaq/routers/`, and the local links
      resolve. Next in sprint 12: SSO/SCIM, multi-node adapter runners, production promotion
      (no spec yet).
- [x] S12-6 — spec 060 finding triage in the API (nightly run of 2026-12-23, UTC):
      `PATCH /api/engagements/{id}/findings/{finding_id}` with `{status, note?}` sets a
      canonical finding's status (roles `owner`, `analyst`, doc 04), and the inbox takes
      `?status=`. It closes the operator guide's gap "no finding triage" for the API; the
      console control is spec 061. No migration: the column and its check constraint exist
      since spec 001. Decisions: the statuses are the stored ones (`accepted_risk`,
      `false_positive`, as `ck_findings_status` and the AI-BOM have them) and doc 02, which
      showed hyphens, is corrected rather than the schema migrated; any status can follow any
      other, because triage is a judgement that may be revised and the audit log holds the
      history; each change writes `finding.triaged` with `before` and `after` in the same
      transaction, and setting the status a finding already has writes nothing; the note is
      the reason for the change and lives in the audit detail only (no column): finding
      responses do not carry it, and it is read where the audit log is read, by the
      engagement's owners through `GET …/audit` (review of #135); only the canonical finding is triaged, a duplicate answers 409 naming it; a
      closed engagement takes no triage (409), like its scope; triage runs under the
      engagement's advisory lock (`lock_engagement`, as ingestion and close do) and takes no
      row lock on the engagement, so a close, a run storing findings or a second triage is
      ordered, `before` is the status really replaced, and it cannot deadlock with a run
      (review of #135); only `status` changes, never body, fingerprint, severity or
      `canonical`; what the status and the note may hold is checked by the triage service
      with fixed messages, not by the request model, because a validation error repeats the
      rejected text and text with an unpaired surrogate can be neither stored in JSONB nor
      encoded into a response (a 500 before; review of #135); for bodies the request model
      itself refuses, the application now answers every request-validation error with the
      default body and each unpaired surrogate replaced by U+FFFD
      (`validation_errors.py`, all routes: the 500 was reachable on any JSON route, and an
      ordinary 422 is unchanged; review of #135); the same handler writes a non-finite
      number (`1e400`, `NaN`) as text, and answers the 422 without the inputs should one
      still not be writable, so the kind of input no longer decides between 422 and 500
      (review of #135).
- [x] S12-7 — spec 061 finding triage in the console (nightly run of 2026-12-26, UTC): the
      findings inbox shows each finding's status and filters by it (`?status=`, asked of the
      API, not filtered in the browser), and the drawer sets the status with an optional note
      for an owner or analyst of an open engagement. No API change. Decisions: the form is
      hidden, with the reason, for a role the API refuses and on a closed engagement, and
      nothing is shown while the role is unknown (as the detections form, spec 054);
      `mayTriage` is its own helper beside `mayWrite`, because the two role sets differ
      (owner/analyst against owner/operator); the note is trimmed, left out when blank and
      kept nowhere in the console after sending, since no response carries it; the button is
      disabled for the finding's own status because the API answers that with no audit entry,
      and the form's submit is guarded too, not only the button; the drawer keeps the
      answered finding when the re-read inbox no longer lists it under the status filter; the
      engagement's state is read under the engagement page's query key so a close made there
      is seen; the note's length is counted in code points like the API's, a late answer
      changes the drawer only while it still shows that finding, and a failed role or
      engagement read is said with a Retry instead of showing nothing (review of #136). Next: the first open, unblocked item of the sprint plan; spec 058 (#133) is Hermes' and
      still open.
- [x] S12-8 — spec 062 engagement members in the API (nightly run of 2026-12-28, UTC):
      `POST …/members` (`{email, role}`), `PATCH …/members/{user_id}` (`{role}`) and
      `DELETE …/members/{user_id}` for the engagement owner, audited as `member.added`,
      `member.role_changed`, `member.removed`. It closes the operator guide's gap "no
      member-management route" (doc 04 always gave the owner "manage members"). No migration:
      the runtime login already writes `engagement_members`. Decisions: a person is added by
      email, matched without case, and must have signed in (users exist from the OIDC `sub`;
      there is no invitation); an add never changes a role (409 naming the current one, PATCH
      changes it); an engagement keeps one *effective* owner, a member row `owner` whose user
      is not org `read_only`, and org admins are not counted; the rule holds for org admins
      too; changes run under the engagement's advisory lock so two owners demoting each other
      cannot both succeed; members are changed in every state, closed included, because
      membership is who may read, not engagement content; the audit detail names the user by
      id and holds no email; the role check comes before the email lookup, so a non-owner
      cannot probe who has an account; org roles stay out (SSO/SCIM direction); the owner role
      is checked again under the lock, read from the database, because the route's check runs
      before the lock and a demoted owner's waiting request could otherwise restore itself;
      NUL and unpaired surrogates are refused before they reach the driver (review of #139).
- [x] S12-9 — spec 063 engagement members in the console (nightly run of 2026-12-30, UTC):
      the engagement page has a **Members** panel: every member reads the list (by email, the
      own row marked), an owner adds a person by email, changes a role in the row's select and
      removes a member after an in-place confirmation. No API change. Decisions:
      `mayManageMembers` (owner; org admin; never org read-only) is a third helper in
      `roles.ts`; the last-owner rule is not re-implemented, the API's 409 is shown; a role
      select is controlled by the stored role, so a choice shows only once the list is read
      again and a refused change falls back by itself; the list is read again after a refusal
      too, so controls disappear when the caller lost the owner role meanwhile; one change at
      a time (the panel's controls are disabled while one runs); only Remove asks for
      confirmation, since an add or a role change is undone with one more click; the two page
      tests now mock the members reads the page makes.
      Next: the first open, unblocked item of the sprint plan; spec 058 (#133) is Hermes' and
      still open.

## Owner / external dependencies (not software; do not block sprints on these)

- [ ] Confirm the public name/domain: GitHub `Sira-Labs/Khandaq` is taken (good); check PyPI name and a
      domain if one is wanted.
- [ ] Production CapRover server (Germany) ordered/confirmed (ADR-0010).
- [ ] Keycloak `khandaq` realm + `khandaq-api` client (before the first real user). Staging: import
      `deploy/keycloak/khandaq-realm-staging.json` on `miftachun.apps.data-and-ai-dude.ch` (Create
      realm), then set the client/broker secrets and
      `KHANDAQ_OIDC_ISSUER=https://miftachun.apps.data-and-ai-dude.ch/realms/khandaq`.
- [ ] Evidence-encryption key / KMS story and its backup (ADR-0006); **losing it makes evidence unreadable**.
- [ ] Backup location for Postgres + evidence bucket; first timed restore drill (ADR-0010).
- [ ] GitHub environments (`staging`, `production`) + secrets + `v*` tag ruleset for promote.yml.
- [ ] Decide adapter-execution shape per server: A (docker socket) for staging/self-host, B (dedicated
      runner host) for production (ADR-0009).
- [ ] Any pilot engagement runs only against systems with signed authorisation (SECURITY.md).

## Decisions log (non-obvious choices)

- 2026-10-02 — R0 foundation laid: orchestrate-not-reimplement (ADR-0001) is the spine of everything;
  the scope lock, audit log and hash-chained evidence ledger are treated as the product, with CODEOWNERS
  and CodeRabbit path-instructions guarding them.
- 2026-10-02 — Canonical finding is a SARIF superset (ADR-0003) so results interoperate; dedup by stable
  fingerprint; severity normalised to five levels (ADR-0004); framework mappings are versioned data with
  both OWASP LLM 2025 and 2026 kept in parallel (ADR-0012).
- 2026-10-02 — Bootable control-plane image shipped so CapRover deploys stop failing at `khandaq-api`
  (no image existed at R0). `khandaq-api` boots with `/api/health` + `/api/version`, fail-closed in
  prod (settings.validate_runtime); `khandaq-web` serves the landing and proxies `/api`; both built and
  pushed to GHCR by `release.yml` on push to main. Domain features still land spec by spec.
- 2026-10-02 — Scope lock hardening (code review): on the old code 8 of 10 crafted targets/requests
  were allowed (e.g. `host` allowed while `base_url` pointed at a denied host; trailing-dot host
  dodging a `*.` deny; missing model under a model restriction; params overriding the model; an
  undeclared rate under a cap; a midnight window opening the previous night; a mistyped zone read as
  UTC) and a string rate crashed with a 500 and no audit record. Targets are now canonicalised and
  must be unambiguous; scope documents are validated on write; evaluation never raises. Spec 002 §6.
- 2026-10-02 — Full code review (4 parallel reviewers, findings verified before fixing). Auth: the
  realm brokers any Google/GitHub account and every login became an org `member` able to create
  engagements and start runs → sign-in now needs a verified email on `KHANDAQ_ALLOWED_EMAILS` (or
  `KHANDAQ_ADMIN_EMAIL`), mirroring Sahifa's `SAHIFA_ALLOWED_EMAILS`; `KHANDAQ_ENV` is strict
  (typos such as `production` would have enabled the dev stub); prod reads only the `__Host-` cookie;
  token attribution moved off a `ContextVar` that never crossed FastAPI's threadpool.
- 2026-10-02 — Adapters fail closed (code review, checked against the pinned upstream packages):
  garak 0.17 writes `total_evaluated`/`fails`, not `total`, so every real garak result was dropped
  and the run read as clean (the recorded fixture was hand-written in the wrong shape; re-recorded in
  the 0.17 shape). PyRIT is now read by `AttackResult.outcome`, with its string `score_value`
  ("0.9") understood; promptfoo errors (`failureReason` 2) are no longer findings. Each parser
  refuses a truncated, incomplete (no garak `completion` record, no wrapper completion count, stats
  mismatch), empty or all-errored report, and `main()` exits non-zero without writing
  `findings.jsonl`, so a run that produced nothing trustworthy fails instead of reporting zero
  findings. Invoking the tools inside the sandbox is still the spec 005/006 Docker follow-up.
- 2026-10-02 — Run-path integrity (code review): the run row and `run.started` were only flushed
  before the adapter executed, so a DB error while saving results (e.g. two concurrent runs racing
  for the same ledger `seq`) rolled back every trace of a run that had already reached the target.
  Now committed first, failures recorded in a fresh transaction, and appends serialised with a
  per-engagement advisory lock. Dedup now spans runs (partial unique index; `dedup_of` links);
  `evidence`/`ledger_entries` are append-only by trigger and TRUNCATE is blocked on all three.
  **Open decision for the owner:** the ledger seals only the adapter-reported sha256, so an evidence
  row's `object_key`/`run_id`/`kind` are outside the chain (triggers stop app-level edits, not a DBA).
  Binding a canonical evidence record into `evidence_hash` changes ADR-0007's formula and would
  invalidate existing staging chains — proposed, not done; needs an ADR. **Resolved by ADR-0014.**
- 2026-10-02 — Rust core hardening (code review): validation dropped every field the typed model
  did not name, which broke the SARIF superset, and it accepted `HIGH` and non-object locations,
  unlike the published schema. Both are fixed. Dedup is now independent of input order, keeps
  every tool's native severity (`x-khandaq.sources`) and unions `also_found_by`. The Navigator
  counts per finding. The ledger refuses malformed hashes and seq overflow, and gains
  `verify_pinned` to detect truncation. `khandaq-py` was outside the workspace, so CI never ran
  fmt/clippy/audit on it; the job now does. pyo3 is bumped from 0.22 to 0.26 (RUSTSEC-2025-0020;
  the affected API is unused here), which also clears pyo3 0.22's clippy false positive.
  **Open decision for the owner:** ADR-0013 (Proposed) would take framework mappings out of the
  fingerprint, because every mapping edit currently re-fingerprints the same issue and defeats
  cross-run dedup.
- 2026-10-02 — Staging naming + worker boot fix: staging is deployed as `khandaq-stg-<role>` on
  `https://khandaq-stg.siralabs.org` (the one-click's `<app>-<role>` shape); the docs said
  `khandaq-<role>-stg` and showed only production values. `deploy/caprover.md` now has a
  per-environment values table — the public origin must be identical on the web app's domain,
  `KHANDAQ_PUBLIC_URL` and the realm render, and the OIDC client id stays `khandaq-api`. Also fixed a
  spec-008 regression: `validate_runtime()` required OIDC settings for every prod role, so the
  worker (deployed without the client secret) would refuse to start; OIDC is now required for the
  `api` role only.
- 2026-10-02 — Keycloak realm import fix: the docs told operators to use **Partial import**, which
  skips `authenticationFlows`/`authenticatorConfig` and the `browserFlow`/`firstBrokerLoginFlow`
  bindings this realm relies on, so the realm came up broken ("could not be created"). Docs now say
  **Create realm → Resource file** (full import), matching Sahifa's working procedure. Also brought the
  realm in line with Sahifa (SSO cookie tried before the IdP redirect; `loginHint` on Google) and
  ported Sahifa's hardened `render.py`. The realm JSON was otherwise identical to Tabayyun's.
- 2026-10-02 — Real authentication landed (spec 008 / ADR-0005): OIDC Authorization-Code + PKCE
  against Keycloak, a backend-for-frontend `__Host-` session cookie (no tokens in the browser), CSRF
  on state-changing requests, and revocable, audited API tokens for automation. The dev header stub
  is now non-prod only; prod fails closed without OIDC and returns 401 (not 501) when unauthenticated.
  This completes the R1 spine: authenticated users → engagement → scope-locked run → deduped/mapped
  findings → sealed/verifiable evidence → framework-mapped report. All R1 specs (001–011) implemented.
- 2026-10-02 — Rust core (PyO3) owns the integrity-critical logic incl. the ledger (ADR-0011/0007);
  Python FastAPI control plane; Procrastinate on Postgres (ADR-0008); adapters isolated per container with
  egress limited to the in-scope target (ADR-0009).
- 2026-10-03 — Fingerprint v2 (ADR-0013 accepted by the owner): framework mappings are no longer
  identity. The fingerprint is `{v: 2, weakness, target, location}`, where `weakness` is the rule id
  unless a versioned equivalence table (`core/khandaq-core/mappings/equivalence.json`, shipped
  empty because no two R1 adapters share a location vocabulary) names a shared one. Schema id
  `khandaq.finding/2`; `/1` still validates. Migration `0004_fingerprint_v2` re-fingerprints stored
  findings, rebuilds `dedup_of`, recomputes a changed group's evidence from each member's own run
  (evidence rows carry `run_id`) and its tools from `source`/`sources`, carries triage over a merge,
  and audits `findings.refingerprinted` per engagement. Downgrade uses a Python copy of the v1
  recipe pinned against the old core's output. The echo adapter's duplicate pair now shares a rule.
- 2026-10-03 — Ledger seals evidence metadata (ADR-0014, owner decision): format-2 entries seal a
  canonical record of the evidence row (id, engagement, run, kind, object key, sha256, bytes,
  redacted) and tag the entry hash with `khandaq.ledger/2`. Without the tag, an entry could be
  relabelled format 1 with the record hash written into `evidence.sha256`, and any metadata would
  verify. Existing entries stay format 1 (migration 0005 adds the column without rewriting a row),
  so pinned report roots stay valid; formats may only rise along a chain; the 0005 downgrade is
  refused once format 2 is in use.
- 2026-10-03 — Users keyed by (`iss`, `sub`) (owner decision, spec 008 behaviour 9): keyed by email,
  a second IdP account that verified the same address became the first user and inherited their
  engagements. Migration 0006 adds `oidc_issuer`/`oidc_subject` (unique pair, both-or-neither) and
  changes no row; pre-0006 users are linked by email on their next verified sign-in. A known account
  follows a verified email change; an email linked to another account is refused, not merged.
  Recovery for a recreated Keycloak user (new `sub`) is a documented, deliberate unlink.
