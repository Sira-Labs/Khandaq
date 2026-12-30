# Spec 063 — Engagement members in the console

Sprint 12, story S12-9. Depends on: 062 (the member routes), 002 (`GET …/members`, the roles).
Packages: `web/src/`, `docs/`. No API change.

## Goal

Since spec 062 an owner manages an engagement's members through the API, but the console shows
no members and has no form. When this spec is done the engagement page lists the members with
their roles to every member, and an owner adds a person by email, changes a role and removes a
member there.

The console decides nothing: the API checks the owner role (again under its lock), the email,
the role and the rule that an engagement keeps an owner, and writes the audit entry. The console
only hides controls the API would refuse and shows the API's refusal when one comes anyway.

## User story

As the owner of an engagement I open its page, see who is on it, add the colleague who will run
the tools as `operator`, and take a person off when they leave, without `curl`.

## Interface

- **`MEMBER_ROLES`** (`web/src/api.ts`): `owner`, `operator`, `analyst`, `viewer`.
- **`api.addMember(id, email, role)`**: `POST /engagements/{id}/members` → the member.
- **`api.changeMemberRole(id, userId, role)`**: `PATCH /engagements/{id}/members/{userId}`.
- **`api.removeMember(id, userId)`**: `DELETE /engagements/{id}/members/{userId}`.
- **`mayManageMembers(me, members)`** (`web/src/roles.ts`): an org admin; otherwise the
  engagement's `owner`; never an org `read_only` user.
- **Members panel** on the engagement page (`MembersPanel`), after the setup panel:
  - the list, by email: email (the user id when the API sent none), role, and "(you)" on the
    signed-in user's row;
  - for a user who may manage: a role select and "Remove" on each row, and below the list a
    form with "member email", "role" (preset `viewer`) and "Add member".

## Behaviour

1. **Reading.** Every member sees the list. While it loads, "Loading…"; when the read fails,
   "Could not load the members" with the error and "Retry".
2. **Who sees the controls.** Only when the signed-in user is known and `mayManageMembers`
   holds. Everyone else sees the list and nothing else. In every engagement state, a closed
   one included (spec 062 rule 5).
3. **Adding.** "Add member" is disabled while the email is blank or a request runs. The email
   is sent trimmed. After success the email field is emptied and the list is read again.
4. **Changing a role.** Choosing another role in a row's select sends the change at once;
   the select shows the stored role again until the list has been read again. Choosing the
   role the member has sends nothing.
5. **Removing.** "Remove" asks once in place ("Remove <email>?" with "Confirm" and "Cancel");
   only "Confirm" sends the request. The list is read again after success.
6. **One request at a time.** While a change runs, the panel's controls are disabled.
7. **A refusal** (403, 404, 409, 422) is shown as "Could not <add the member | change the
   role | remove the member> (<code>): <the API's message>", and the list is read again, so
   the panel shows what the API holds (for example after the caller lost the owner role).
8. **Invariants.** The console performs no write other than the three routes of spec 062.
   Emails are other people's data and are rendered as text. The last-owner rule is not
   re-implemented: the API's 409 is shown.

## Acceptance criteria

- [x] Every member sees the list with roles; "(you)" marks the own row.
- [x] An owner and an org admin see the controls; operator, analyst, viewer and an org
      read-only owner row see the list only.
- [x] Add, change role and remove each send the one request and read the list again.
- [x] Remove needs the confirmation; Cancel sends nothing.
- [x] A blank email sends nothing; the same role sends nothing.
- [x] The API's refusal is shown with code and message and the list is read again.
- [x] A failed read of the list is said, with Retry.
- [x] `pnpm lint`, `pnpm test`, `pnpm build` pass.

## Test cases

Unit (`web/src/__tests__/roles.test.ts`): `mayManageMembers` for admin, read_only, owner,
operator, analyst, viewer, a non-member and unknown members.
Component (`web/src/__tests__/members.test.tsx`): the list and its order, "(you)", a member
without email; controls for owner and admin, none for the other roles; add with a trimmed
email and the emptied field; blank email; role change and the same role; remove with Confirm
and with Cancel; a 409 on demoting the last owner shown and the list re-read; a 404 on add;
controls disabled while a request runs; the failed read with Retry.
Security: an email that looks like markup is rendered as text; no control for a role the API
refuses.

## Out of scope

- Org roles (no route, spec 062).
- Inviting a person who has never signed in.
- A console view of the audit log, where member changes are recorded.
