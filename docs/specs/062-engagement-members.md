# Spec 062 — Engagement members in the API

Sprint 12, story S12-8. Depends on: 002 (engagements, the member roles, `GET …/members`), 001
(the audit log), 008 (users exist after their first sign-in). Packages: `api/`, `docs/`. No
migration, no change to the scope lock, the audit log's mechanism or the evidence ledger.

## Goal

Doc 04 gives the engagement `owner` the right to manage members and lists "member change" among
the audited actions, but no route does it: the operator guide tells an admin to write SQL with
the database owner's login, which no audit entry records. When this spec is done an owner adds a
person who has signed in, changes a member's role and removes a member through the API, and
every change is in the engagement's audit log.

## User story

As the owner of an engagement I add the colleague who will run the tools as `operator` and the
client's reviewer as `viewer`, and take a person off the engagement when they leave the
project, without asking a platform admin for SQL.

## Interface

All three need the engagement `owner` role (an org admin is one). Roles are the stored ones:
`owner`, `operator`, `analyst`, `viewer`.

- **`POST /api/engagements/{id}/members`**, body `{"email": "...", "role": "operator"}` →
  `201` with the member (`{user_id, role, email}`, as `GET …/members` lists it).
- **`PATCH /api/engagements/{id}/members/{user_id}`**, body `{"role": "analyst"}` → `200`
  with the member.
- **`DELETE /api/engagements/{id}/members/{user_id}`** → `204`.
- **Audit actions**, each with the engagement id and the acting user:
  `member.added` `{user_id, role}`, `member.role_changed` `{user_id, before, after}`,
  `member.removed` `{user_id, role}`.

## Behaviour

1. **Adding.** The email names a user who has signed in at least once; it is matched without
   regard to case and surrounding blanks. No such user: `404` "no user with this email has
   signed in yet". Already a member: `409` naming the current role (the role is changed with
   PATCH, so an add never silently changes one).
2. **Changing a role.** `404` when the user is no member of this engagement. The role the
   member already has: `200`, nothing changes and no audit entry is written.
3. **Removing.** `404` when the user is no member of this engagement.
4. **An engagement keeps an owner.** A change or removal that would leave the engagement
   without a member who is effectively its owner is refused with `409`. Effectively an owner:
   a member row with role `owner` whose user is not org `read_only` (that org role caps every
   engagement role at `viewer`, spec 002). Org admins are not counted: the engagement's own
   members must be able to run it. Owners may demote or remove themselves under the same rule.
5. **Every state.** Membership is who may read and act, not engagement content: it is changed
   in `draft`, `active` and `closed` alike, so a reviewer can be given a closed engagement's
   report and a person who left can be removed from it.
6. **Refused input** is a `422` with a fixed message: a role that is not one of the four, an
   email that is empty, longer than 320 characters, not text, or holding a character the database
   cannot store (NUL, an unpaired surrogate). A `user_id` holding one names no member (`404`). The request models check only
   the types; what the strings hold is checked by the service (as spec 060 rule 7).
7. **Invariants.** Each change and its audit entry are written in one transaction, under the
   engagement's advisory lock (`ledger.lock_engagement`), so two owners demoting each other
   cannot both succeed and the audit entry's `before` is the role really replaced. The caller's
   owner role is checked again under that lock, from the database: a request that waited behind
   the change that demoted or removed its caller, or made them org `read_only`, answers `403`
   and writes nothing (review of #139). The audit
   detail carries the user's id, not the email. Only `engagement_members` is written; org roles
   are not changed by these routes. A caller without the owner role learns nothing about who
   has an account: the role check comes first.

## Acceptance criteria

- [x] An owner adds a signed-in user by email in each of the four roles; the member appears in
      `GET …/members` and gets that access.
- [x] An owner changes a role and removes a member; the removed person is refused (403) after.
- [x] Each change writes its audit entry with the acting user; an unchanged role writes none.
- [x] Operator, analyst, viewer, an org read-only owner row and a non-member are refused (403)
      on all three routes and nothing is written.
- [x] An org admin who is no member may do all three.
- [x] The last effective owner can be neither demoted nor removed (409), also by an org admin,
      and also when another owner row belongs to an org read-only user.
- [x] Unknown email 404, already a member 409, unknown member 404, another engagement's member
      404; bad role and bad email 422; nothing is written in any of these.
- [x] Membership changes work on a closed engagement.
- [x] A request that waited for the lock behind its caller's demotion, removal or org
      `read_only` is refused (403) and writes nothing, on all three routes.
- [x] An email or a user id with a NUL or an unpaired surrogate is a 422 / 404, not a 500.
- [x] `make lint` and the API tests pass.

## Test cases

Integration (`api/tests/test_engagement_members.py`, Postgres): the cases above, one test per
criterion; the email match with other case and blanks; two concurrent demotions of the two
owners, of which exactly one succeeds; the audit detail holds no email; a request held at the
lock while its caller is demoted, removed or made org `read_only` (nine cases: three routes,
three ways); unstorable text in the email and the user id.
Security: the role check before any lookup (a non-owner gets 403 for a known and an unknown
email alike); the scope, the ledger and the findings of the engagement are unchanged by
membership changes.

## Out of scope

- The members in the console (the next spec).
- Org roles (`admin`, `member`, `read_only`): still set at first sign-in or by SQL; changing
  them is product direction for SSO/SCIM (sprint 12).
- Inviting a person who has never signed in.
