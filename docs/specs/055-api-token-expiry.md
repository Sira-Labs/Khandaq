# Spec 055 — API tokens expire

Sprint 12, story S12-1. Depends on: 008 (API tokens, the `api_tokens` table and the
`/api/auth/tokens` routes), 001 (the creation-time migration baseline). Packages:
`api/src/khandaq/settings.py`, `api/src/khandaq/models.py`, `api/src/khandaq/auth/service.py`,
`api/src/khandaq/routers/auth.py`, one migration, `api/tests/`, `docs/`. No change to sessions,
OIDC, roles, the console, the scope lock, the audit log's shape, the evidence ledger or the run
lifecycle.

## Goal

An API token minted today authenticates forever: it carries no expiry, only revocation ends it,
and a token forgotten on a build server stays valid until someone notices. When this spec is done
every token has an `expires_at`, taken from a deployment-wide lifetime (`KHANDAQ_API_TOKEN_TTL_DAYS`,
default 90 days) or from the creation request (`ttl_days`, 1–365), and an expired token is refused
with the same 401 as a revoked or unknown one. The token list shows the expiry and migration 0019
gives every existing token one (90 days from its creation).

## User story

As the owner of an engagement's automation, I want every API token I mint to stop working after a
bounded lifetime, so that a token I forgot to revoke — on a CI runner, a laptop or a note — cannot
act on my engagements indefinitely, and I can see when each token of mine runs out.

## Interface

- **Setting `KHANDAQ_API_TOKEN_TTL_DAYS`** (`Settings.api_token_ttl_days`, integer, default `90`,
  1–365): the lifetime, in days, a token gets when the creation request names none. A value
  outside 1–365 is refused when the settings are built (pydantic validation error at start), as
  `KHANDAQ_ARTEFACT_MAX_MB` is.
- **`POST /api/auth/tokens`** — request body `{name, ttl_days?}`:
  - `name` — string, 1–120 characters, as in spec 008.
  - `ttl_days` — optional integer, 1–365. Absent (or `null`) = `api_token_ttl_days` from the
    settings. `0`, a negative number, `366`, a fraction or a string → 422 (request validation),
    no token is created.
  - Response 201: `{id, name, token, expires_at}` — the one-time plaintext `token` as today, and
    `expires_at`, an ISO 8601 UTC timestamp, when the token stops working.
- **`GET /api/auth/tokens`** — each row gains `expires_at` (ISO 8601 UTC); `id`, `name`,
  `created_at`, `last_used_at`, `revoked_at` are unchanged, in the same order.
- **`DELETE /api/auth/tokens/{token_id}`** — unchanged (204, revocation as today).
- **`api_tokens.expires_at`** — `timestamptz NOT NULL`: the moment at or after which the token is
  refused.
- **Migration `0019_api_token_expiry`** (revises `0018_incident_detections`): adds `expires_at`
  where the table lacks it, sets every existing row to `created_at + interval '90 days'`, then
  makes the column `NOT NULL`. Downgrade drops the column.

## Behaviour

1. **A created token carries an expiry.** `POST /api/auth/tokens` sets
   `expires_at = now + ttl_days days` (`ttl_days` from the request when given, else
   `api_token_ttl_days`); the 201 response and every later `GET /api/auth/tokens` row read that
   stored value. The plaintext still starts with `kqt_` and is still shown once; the row still
   holds only its sha256 hash.
2. **An expired token is refused.** A request with `Authorization: Bearer <token>` whose row has
   `expires_at <= now` is answered with the 401 of spec 008 (`invalid or revoked API token`), like
   a revoked or unknown token — the client cannot tell the three apart, and nothing about the
   token (name, id, expiry) is echoed. A token whose `expires_at` is in the future authenticates
   as today.
3. **Expiry is fixed at creation.** No route extends or changes `expires_at`; extending a token's
   life means minting a new one and revoking the old one. Revocation is unchanged and independent
   of expiry: a revoked token is refused whatever its `expires_at`, and an expired token stays
   listed with its `revoked_at` unless revoked.
4. **A bad lifetime is refused before anything is stored.** `ttl_days` outside 1–365, or a
   `ttl_days` that is not an integer, is the API's 422 validation answer; no `api_tokens` row is
   created (the token count of the user is unchanged). A `KHANDAQ_API_TOKEN_TTL_DAYS` outside
   1–365 stops the app from starting, like the other bounded settings.
5. **Existing tokens get 90 days from their creation (migration 0019).** An install upgraded from
   0018 keeps every token row and its hash; a token created more than 90 days before the upgrade
   is therefore already expired after it and must be re-minted, one created less than 90 days ago
   expires on its 90th day. The row's `created_at`, `last_used_at` and `revoked_at` are not
   changed. A fresh database (0001's creation-time baseline) already has the column.
6. **The audit trail is unchanged.** `token.create` and `token.revoke` keep their detail
   (`{"token_id": …}`) and actor; an expired token's refused request writes no audit row, as a
   revoked one's does not today.
7. **Nothing else changes.** Session lifetime (`session_ttl_hours`), the login and callback, roles
   and org-level access, the console (which does not show the expiry yet), the scope lock, the
   evidence ledger, the report and the run lifecycle are untouched.

## Acceptance criteria

- [x] `Settings().api_token_ttl_days` is 90; `KHANDAQ_API_TOKEN_TTL_DAYS` sets it; 0 and 366 are
      refused when the settings are built.
- [x] `POST /api/auth/tokens` with only a name returns an `expires_at` about 90 days ahead and
      stores it; with `ttl_days: 7` it is about 7 days ahead; `ttl_days` 0 or 366 or `"soon"` is a
      422 and creates no token.
- [x] A token whose `expires_at` has passed is refused 401 on `GET /api/auth/me` and on an
      engagement write, with the same answer as a revoked token; a token expiring in the future
      still works.
- [x] `GET /api/auth/tokens` lists `expires_at` for every token of the caller.
- [x] Migration 0019 adds `expires_at` (`NOT NULL`) to an install at 0018, fills every existing row
      with `created_at + 90 days`, keeps the rows, and downgrade drops the column; the schema test
      names the new head revision.
- [x] `make lint` and `make test` are green; the new migration and auth tests pass against
      PostgreSQL 16 (or are reported as run in CI).

## Test cases

Integration (`api/tests/test_auth.py`, require `KHANDAQ_TEST_DATABASE_URL`):
`a new token expires after the default ttl and the list shows it`,
`a token can be given its own ttl and an out-of-range one is refused`,
`an expired token is refused like a revoked one`.
Settings (`api/tests/test_settings.py`): `the api token ttl must be between one and 365 days`.
Migrations (`api/tests/test_migrations.py`):
`test_0019_gives_existing_tokens_an_expiry`: an install downgraded to 0018 with a token row dated
more and less than 90 days ago, upgraded, has `expires_at` `NOT NULL` with `created_at + 90 days`
on both rows; the downgrade removes the column.
Schema (`api/tests/test_schema.py`): `test_version_reports_revision` names `0019_api_token_expiry`.

## Out of scope

- Showing the expiry in the console's Tokens page (a follow-up story in Sprint 12).
- Scopes or per-engagement restrictions on a token, IP binding, a rotation endpoint that extends a
  token, a per-user token cap and a deletion of long-revoked rows.
- Changing the default session lifetime or the login flow.
