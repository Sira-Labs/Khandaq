# Spec 056 — The token expiry in the console

Sprint 12, story S12-2. Depends on: 055 (every API token has `expires_at`; `ttl_days` on
creation), 019 (the Tokens page). Packages: `web/src/`, `docs/`. No API change.

## Goal

Since spec 055 every API token stops working at its `expires_at`, and the creation request can
name a lifetime. The console's Tokens page shows neither: a token that has run out looks like one
that works, and a token can only be minted with the deployment's default lifetime. When this spec
is done the page shows when each token runs out (or that it has), and lets its owner choose the
lifetime of a new token.

The console decides nothing: the expiry shown is the API's `expires_at`, and the API validates
the lifetime (1–365 days) whatever the form sent.

## User story

As the owner of a deployment's automation I look at my tokens and see which one stops working
next week, so I replace it before the nightly smoke test fails. For a one-off script I mint a
token that lives a day.

## Interface

- **`ApiToken.expires_at`** (`string | null`): the API's field. `null` or absent only against an
  API older than spec 055.
- **`api.createToken(name, ttlDays?)`**: sends `{name}` or `{name, ttl_days}`; the response type
  gains `expires_at`.
- **Tokens page, list.** Each row shows, after created/last used:
  - `expires <local time>` for a token still valid;
  - the same in amber with `(in N days)` / `(in less than a day)` when at most 7 days remain;
  - `expired <local time>` for a token whose `expires_at` is at or before now. Such a row keeps
    its Revoke button (rule 4).
  - A revoked token reads `revoked` as before and shows no expiry.
  - Nothing about the expiry when the API sent none.
- **Tokens page, form.** A field "lifetime in days" next to the name, empty by default.
  - Empty: `ttl_days` is not sent, the API applies the deployment's default.
  - A whole number from 1 to 365: sent as `ttl_days`.
  - Anything else: the hint "A lifetime is a whole number of days from 1 to 365." and the Create
    button is disabled; nothing is sent.
- **Tokens page, new token.** The once-shown box also says `Valid until <local time>.` when the
  response has `expires_at`.

## Behaviour and rules

1. **The API's time is shown, not computed.** "Expired" compares the API's `expires_at` with the
   browser's clock at render; the lifetime a token was minted with is not kept or re-derived.
2. **Empty means the default.** The console does not know the deployment's default and does not
   show a number for it.
3. **The form refuses what the API would refuse.** `0`, `366`, `1.5`, `7d` and text are not
   sent; the API's own 422 is still shown if it answers one.
4. **Expired is not revoked.** The two read differently; a revoked token stays `revoked` even
   after its expiry has passed. Every token without `revoked_at` can be revoked, whatever its
   expiry: "expired" is judged by the browser's clock, and a clock that runs ahead must not take
   Revoke from a token the API still accepts.
5. **Invariant.** The page shows no token value except the one of the token just created, once
   (spec 019). The expiry adds no secret.

## Acceptance criteria

- [x] A valid token's row shows its expiry; one within 7 days shows how long is left.
- [x] An expired token reads `expired …` and can still be revoked; a revoked one reads `revoked`.
- [x] A row without `expires_at` shows no expiry and keeps its Revoke button.
- [x] With the lifetime empty the request carries no `ttl_days`; with `30` it carries 30.
- [x] `0`, `366`, `1.5` and text disable Create, show the hint and send nothing.
- [x] The new-token box shows the token once and until when it is valid.

## Test cases

Unit (`web/src/__tests__/tokens.test.tsx`): `tells a valid, a soon-expiring and an expired
token apart` (`tokenExpiry`), `reads a lifetime or refuses it` (`parseLifetime`), `lists tokens,
shows a new one once, and revokes` (extended: the expiry of each row, Revoke on the expired one,
the default request, `Valid until`), `sends the lifetime it is given and refuses what the
API would refuse`, `shows a refusal`.
Unit (`web/src/__tests__/api.test.ts`): `createToken sends a lifetime only when it is given one`.
Security: the page test asserts the list holds no token value.

## Out of scope

- Extending or renewing a token (spec 055: expiry is fixed at creation).
- A warning outside the Tokens page (banner, email) before a token expires.
- Showing the deployment's default lifetime (it would need an API field).
- The rest of sprint 12: SSO/SCIM, multi-node adapter runners, production promotion.
