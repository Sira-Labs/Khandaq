"""Engagement member management (spec 062), against Postgres. All people are synthetic."""

from __future__ import annotations

import os
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
ROLES = ["owner", "operator", "analyst", "viewer"]


@pytest.fixture(scope="module")
def env():
    from khandaq import main, migrate
    from khandaq.deps import get_session

    engine = create_engine(TEST_URL, future=True)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)

    def _get_session():
        with Session(engine) as s:
            try:
                yield s
            except Exception:
                s.rollback()
                raise

    app = main.create_app()
    app.dependency_overrides[get_session] = _get_session
    yield TestClient(app), engine
    engine.dispose()


def _as(email: str) -> dict:
    return {"X-Khandaq-Dev-User": email}


def _user(db, email: str, org_role: str = "member") -> str:
    """A person who has signed in: a users row."""
    from khandaq import models as m

    with Session(db) as s:
        user = m.User(email=email, org_role=org_role)
        s.add(user)
        s.commit()
        return user.id


def _engagement(client, name: str) -> str:
    r = client.post("/api/engagements", json={"name": name}, headers=OWNER)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _add(client, eng: str, email, role, headers=OWNER):
    return client.post(
        f"/api/engagements/{eng}/members", json={"email": email, "role": role}, headers=headers
    )


def _change(client, eng: str, user_id: str, role, headers=OWNER):
    return client.patch(
        f"/api/engagements/{eng}/members/{user_id}", json={"role": role}, headers=headers
    )


def _remove(client, eng: str, user_id: str, headers=OWNER):
    return client.delete(f"/api/engagements/{eng}/members/{user_id}", headers=headers)


def _members(client, eng: str, headers=OWNER) -> dict[str, str]:
    r = client.get(f"/api/engagements/{eng}/members", headers=headers)
    assert r.status_code == 200, r.text
    return {m["email"]: m["role"] for m in r.json()}


def _audits(db, eng: str) -> list[tuple[str, dict, str]]:
    """The engagement's member audit entries, oldest first: action, detail, actor email."""
    with db.begin() as conn:
        return [
            (row[0], row[1], row[2])
            for row in conn.execute(
                text(
                    "SELECT a.action, a.detail, u.email FROM audit_log a "
                    "LEFT JOIN users u ON u.id = a.actor_user_id "
                    "WHERE a.engagement_id = :e AND a.action LIKE 'member.%' ORDER BY a.at, a.ctid"
                ),
                {"e": eng},
            )
        ]


def _owner_id(client) -> str:
    return client.get("/api/auth/me", headers=OWNER).json()["id"]


@pytest.mark.parametrize("role", ROLES)
def test_an_owner_adds_a_signed_in_user_in_each_role(env, role):
    client, db = env
    eng = _engagement(client, f"members: add {role}")
    email = f"add-{role}@test"
    uid = _user(db, email)
    # Before: no access at all.
    assert client.get(f"/api/engagements/{eng}", headers=_as(email)).status_code == 403

    r = _add(client, eng, email, role)

    assert r.status_code == 201, r.text
    assert r.json() == {"user_id": uid, "role": role, "email": email}
    assert _members(client, eng)[email] == role
    assert client.get(f"/api/engagements/{eng}", headers=_as(email)).status_code == 200
    assert _audits(db, eng) == [("member.added", {"user_id": uid, "role": role}, "owner@test")]


def test_the_email_is_matched_without_case_and_surrounding_blanks(env):
    client, db = env
    eng = _engagement(client, "members: email match")
    uid = _user(db, "Mixed.Case@Test")

    r = _add(client, eng, "  mixed.case@test ", "viewer")

    assert r.status_code == 201, r.text
    assert r.json() == {"user_id": uid, "role": "viewer", "email": "Mixed.Case@Test"}


def test_two_users_differing_only_in_case_are_told_apart_by_the_exact_spelling(env):
    client, db = env
    eng = _engagement(client, "members: case twins")
    lower = _user(db, "twin@test")
    _user(db, "Twin@Test")

    assert _add(client, eng, "twin@test", "viewer").json()["user_id"] == lower
    # A spelling that is neither of the two names nobody.
    assert _add(client, eng, "TWIN@TEST", "viewer").status_code == 404


def test_an_owner_changes_a_role_and_the_access_follows(env):
    client, db = env
    eng = _engagement(client, "members: change")
    uid = _user(db, "change@test")
    assert _add(client, eng, "change@test", "viewer").status_code == 201
    audit_url = f"/api/engagements/{eng}/audit"
    assert client.get(audit_url, headers=_as("change@test")).status_code == 403

    r = _change(client, eng, uid, "owner")

    assert r.status_code == 200, r.text
    assert r.json() == {"user_id": uid, "role": "owner", "email": "change@test"}
    assert client.get(audit_url, headers=_as("change@test")).status_code == 200
    assert _audits(db, eng)[-1] == (
        "member.role_changed",
        {"user_id": uid, "before": "viewer", "after": "owner"},
        "owner@test",
    )


def test_the_role_a_member_already_has_changes_nothing_and_audits_nothing(env):
    client, db = env
    eng = _engagement(client, "members: same role")
    uid = _user(db, "same@test")
    _add(client, eng, "same@test", "analyst")
    before = _audits(db, eng)

    r = _change(client, eng, uid, "analyst")

    assert r.status_code == 200 and r.json()["role"] == "analyst"
    assert _audits(db, eng) == before


def test_an_owner_removes_a_member_who_is_refused_afterwards(env):
    client, db = env
    eng = _engagement(client, "members: remove")
    uid = _user(db, "remove@test")
    _add(client, eng, "remove@test", "operator")
    assert client.get(f"/api/engagements/{eng}", headers=_as("remove@test")).status_code == 200

    r = _remove(client, eng, uid)

    assert r.status_code == 204 and r.content == b""
    assert "remove@test" not in _members(client, eng)
    assert client.get(f"/api/engagements/{eng}", headers=_as("remove@test")).status_code == 403
    assert _audits(db, eng)[-1] == (
        "member.removed",
        {"user_id": uid, "role": "operator"},
        "owner@test",
    )
    # The person still has an account and can be added again.
    assert _add(client, eng, "remove@test", "viewer").status_code == 201


@pytest.mark.parametrize("role", ["operator", "analyst", "viewer", None, "read_only_owner"])
def test_only_an_owner_manages_members_and_a_refusal_writes_nothing(env, role):
    client, db = env
    eng = _engagement(client, f"members: refused {role}")
    caller = f"caller-{role}@test"
    _user(db, caller, org_role="read_only" if role == "read_only_owner" else "member")
    target = _user(db, f"target-{role}@test")
    _add(client, eng, f"target-{role}@test", "viewer")
    if role is not None:
        _add(client, eng, caller, "owner" if role == "read_only_owner" else role)
    members, audits = _members(client, eng), _audits(db, eng)
    _user(db, f"known-{role}@test")

    # The role check comes before any lookup: a known and an unknown email answer alike.
    for email in (f"known-{role}@test", f"nobody-{role}@test"):
        assert _add(client, eng, email, "viewer", headers=_as(caller)).status_code == 403
    assert _change(client, eng, target, "owner", headers=_as(caller)).status_code == 403
    assert _remove(client, eng, target, headers=_as(caller)).status_code == 403

    assert _members(client, eng) == members
    assert _audits(db, eng) == audits


def test_an_org_admin_who_is_no_member_manages_members(env):
    client, db = env
    eng = _engagement(client, "members: admin")
    _user(db, "admin-m@test", org_role="admin")
    uid = _user(db, "by-admin@test")
    admin = _as("admin-m@test")

    assert _add(client, eng, "by-admin@test", "viewer", headers=admin).status_code == 201
    assert _change(client, eng, uid, "analyst", headers=admin).status_code == 200
    assert _remove(client, eng, uid, headers=admin).status_code == 204

    assert [(a, who) for a, _, who in _audits(db, eng)] == [
        ("member.added", "admin-m@test"),
        ("member.role_changed", "admin-m@test"),
        ("member.removed", "admin-m@test"),
    ]
    assert "admin-m@test" not in _members(client, eng)


def test_the_last_owner_is_neither_demoted_nor_removed(env):
    client, db = env
    eng = _engagement(client, "members: last owner")
    _user(db, "admin-l@test", org_role="admin")
    owner = _owner_id(client)
    audits = _audits(db, eng)

    for headers in (OWNER, _as("admin-l@test")):  # not by the owner, not by an org admin
        r = _change(client, eng, owner, "viewer", headers=headers)
        assert r.status_code == 409 and "at least one owner" in r.json()["detail"]
        assert _remove(client, eng, owner, headers=headers).status_code == 409

    assert _members(client, eng) == {"owner@test": "owner"}
    assert _audits(db, eng) == audits


def test_an_owner_row_of_an_org_read_only_user_does_not_count_as_an_owner(env):
    client, db = env
    eng = _engagement(client, "members: read-only owner row")
    _user(db, "capped@test", org_role="read_only")
    _add(client, eng, "capped@test", "owner")
    owner = _owner_id(client)

    # The capped user is effectively a viewer, so the first owner is still the last one.
    assert _change(client, eng, owner, "operator").status_code == 409
    assert _remove(client, eng, owner).status_code == 409


def test_an_owner_leaves_once_another_owner_is_there(env):
    client, db = env
    eng = _engagement(client, "members: hand over")
    _user(db, "second@test")
    _add(client, eng, "second@test", "owner")
    owner = _owner_id(client)

    assert _change(client, eng, owner, "viewer").status_code == 200
    # No longer an owner: the same person cannot change anything now.
    assert _change(client, eng, owner, "owner").status_code == 403
    assert _remove(client, eng, owner, headers=_as("second@test")).status_code == 204
    assert _members(client, eng, headers=_as("second@test")) == {"second@test": "owner"}


def test_two_owners_demoting_each_other_at_once_leave_one_owner(env):
    client, db = env
    eng = _engagement(client, "members: race")
    second = _user(db, "racer@test")
    _add(client, eng, "racer@test", "owner")
    first = _owner_id(client)
    answers: dict[str, int] = {}
    go = threading.Barrier(2)

    def demote(who: str, target: str, headers: dict) -> None:
        go.wait()
        answers[who] = _change(client, eng, target, "viewer", headers=headers).status_code

    threads = [
        threading.Thread(target=demote, args=("first", second, OWNER)),
        threading.Thread(target=demote, args=("second", first, _as("racer@test"))),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    # One demotion wins; the other is refused, by the owner rule or because its caller is no
    # longer an owner. Never both: the engagement keeps an owner.
    assert sorted(answers.values())[0] == 200
    assert sorted(answers.values())[1] in (403, 409)
    with db.begin() as conn:
        owners = conn.execute(
            text(
                "SELECT count(*) FROM engagement_members "
                "WHERE engagement_id = :e AND role = 'owner'"
            ),
            {"e": eng},
        ).scalar_one()
    assert owners == 1


@pytest.mark.parametrize("how", ["demoted", "removed", "org_read_only"])
@pytest.mark.parametrize("attempt", ["restore", "add", "remove"])
def test_a_request_that_waited_behind_its_callers_demotion_writes_nothing(
    env, how, attempt, monkeypatch
):
    """PR #139 review: the owner check is repeated under the engagement's lock."""
    from khandaq import members as members_service
    from khandaq.ledger import lock_engagement

    # The request says when it reaches the lock: by then the route's role check has passed, so
    # the 403 asserted below can only come from the check under the lock.
    at_the_lock = threading.Event()

    def announced_lock(session, engagement_id):
        at_the_lock.set()
        lock_engagement(session, engagement_id)

    monkeypatch.setattr(members_service, "lock_engagement", announced_lock)

    client, db = env
    eng = _engagement(client, f"members: late {how} {attempt}")
    late = f"late-{how}-{attempt}@test"
    late_id = _user(db, late)
    _add(client, eng, late, "owner")
    victim = _user(db, f"victim-{how}-{attempt}@test")
    _add(client, eng, f"victim-{how}-{attempt}@test", "viewer")
    _user(db, f"friend-{how}-{attempt}@test")
    audits = _audits(db, eng)
    answers: list = []

    def request() -> None:
        if attempt == "restore":
            answers.append(_change(client, eng, late_id, "owner", headers=_as(late)))
        elif attempt == "add":
            answers.append(
                _add(client, eng, f"friend-{how}-{attempt}@test", "owner", headers=_as(late))
            )
        else:
            answers.append(_remove(client, eng, victim, headers=_as(late)))

    # Another owner's change holds the engagement's lock. The late request passes the route's
    # role check (its caller is still an owner) and waits for the lock.
    with Session(db) as other:
        lock_engagement(other, eng)
        thread = threading.Thread(target=request)
        at_the_lock.clear()  # the setup's own member changes passed the lock too
        thread.start()
        assert at_the_lock.wait(timeout=20)
        thread.join(timeout=0.5)
        assert thread.is_alive() and not answers  # it waits for the lock
        statement = {
            "demoted": "UPDATE engagement_members SET role = 'viewer' "
            "WHERE engagement_id = :e AND user_id = :u",
            "removed": "DELETE FROM engagement_members WHERE engagement_id = :e AND user_id = :u",
            "org_read_only": "UPDATE users SET org_role = 'read_only' "
            "WHERE id = :u AND CAST(:e AS text) IS NOT NULL",
        }[how]
        other.execute(text(statement), {"e": eng, "u": late_id})
        other.commit()
    thread.join(timeout=20)
    assert not thread.is_alive()

    assert answers[0].status_code == 403, answers[0].text
    members = _members(client, eng)
    expected = {"demoted": "viewer", "removed": None, "org_read_only": "owner"}[how]
    assert members.get(late) == expected
    assert members[f"victim-{how}-{attempt}@test"] == "viewer"
    assert f"friend-{how}-{attempt}@test" not in members
    assert _audits(db, eng) == audits


def test_text_the_database_cannot_take_is_refused_not_an_error(env):
    """PR #139 review: a NUL or an unpaired surrogate must not reach the driver."""
    client, db = env
    eng = _engagement(client, "members: unstorable")
    audits = _audits(db, eng)

    for body in (
        b'{"email": "bad\\u0000@test", "role": "viewer"}',
        b'{"email": "bad\\ud800@test", "role": "viewer"}',
    ):
        r = client.post(
            f"/api/engagements/{eng}/members",
            content=body,
            headers={**OWNER, "Content-Type": "application/json"},
        )
        assert r.status_code == 422, r.text
        assert r.json()["detail"] == "email holds a character that cannot be stored"
    assert _change(client, eng, "usr_%00", "viewer").status_code == 404
    assert _remove(client, eng, "usr_%00").status_code == 404
    assert _audits(db, eng) == audits


def test_what_cannot_be_done_is_refused_and_writes_nothing(env):
    client, db = env
    eng = _engagement(client, "members: refusals")
    other = _engagement(client, "members: refusals, other")
    uid = _user(db, "there@test")
    elsewhere = _user(db, "elsewhere@test")
    _add(client, eng, "there@test", "analyst")
    _add(client, other, "elsewhere@test", "analyst")
    members, audits = _members(client, eng), _audits(db, eng)

    r = _add(client, eng, "never-signed-in@test", "viewer")
    assert r.status_code == 404 and "signed in" in r.json()["detail"]
    r = _add(client, eng, "there@test", "owner")
    assert r.status_code == 409 and r.json()["detail"] == "already a member with role analyst"
    # A member of another engagement is no member here, and an unknown id neither.
    for missing in (elsewhere, "usr_missing"):
        assert _change(client, eng, missing, "viewer").status_code == 404
        assert _remove(client, eng, missing).status_code == 404
    assert _add(client, "eng_missing", "there@test", "viewer").status_code == 404

    for role in ("admin", "Owner", "", "read_only", None, 3, ["owner"]):
        assert _add(client, eng, "elsewhere@test", role).status_code == 422, role
        assert _change(client, eng, uid, role).status_code == 422, role
    for email in ("", "   ", "x" * 321, None, 7, ["there@test"]):
        assert _add(client, eng, email, "viewer").status_code == 422, email
    assert client.post(f"/api/engagements/{eng}/members", json={}, headers=OWNER).status_code == 422
    r = _change(client, eng, uid, "boss")
    assert r.json()["detail"] == "role must be one of: owner, operator, analyst, viewer"

    assert _members(client, eng) == members
    assert _audits(db, eng) == audits


def test_members_are_managed_on_a_closed_engagement(env):
    client, db = env
    eng = _engagement(client, "members: closed")
    r = client.post(f"/api/engagements/{eng}/close", headers=OWNER)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "closed"
    uid = _user(db, "reviewer@test")

    assert _add(client, eng, "reviewer@test", "viewer").status_code == 201
    assert _change(client, eng, uid, "analyst").status_code == 200
    assert _remove(client, eng, uid).status_code == 204


def test_the_audit_detail_names_the_user_by_id_and_holds_no_email(env):
    client, db = env
    eng = _engagement(client, "members: audit detail")
    uid = _user(db, "private.person@test")
    _add(client, eng, "private.person@test", "viewer")
    _change(client, eng, uid, "operator")
    _remove(client, eng, uid)

    details = [detail for _, detail, _ in _audits(db, eng)]
    assert details == [
        {"user_id": uid, "role": "viewer"},
        {"user_id": uid, "before": "viewer", "after": "operator"},
        {"user_id": uid, "role": "operator"},
    ]
    assert "private.person" not in str(details)
    # The owner reads the entries where the audit log is read.
    r = client.get(f"/api/engagements/{eng}/audit", headers=OWNER)
    actions = [e["action"] for e in r.json() if e["action"].startswith("member.")]
    assert sorted(actions) == ["member.added", "member.removed", "member.role_changed"]


def test_membership_changes_touch_neither_scope_nor_ledger(env):
    client, db = env
    eng = _engagement(client, "members: untouched")

    def counts() -> tuple:
        with db.begin() as conn:
            return tuple(
                conn.execute(
                    text(f"SELECT count(*) FROM {table} WHERE engagement_id = :e"),  # noqa: S608
                    {"e": eng},
                ).scalar_one()
                for table in ("scopes", "ledger_entries", "evidence", "findings", "runs")
            )

    before = counts()
    uid = _user(db, "quiet@test")
    _add(client, eng, "quiet@test", "viewer")
    _change(client, eng, uid, "analyst")
    _remove(client, eng, uid)
    assert counts() == before
    with db.begin() as conn:
        org_role = conn.execute(
            text("SELECT org_role FROM users WHERE id = :u"), {"u": uid}
        ).scalar_one()
    assert org_role == "member"
