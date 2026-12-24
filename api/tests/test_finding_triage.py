"""Finding triage (spec 060), against Postgres. Engagements, runs and findings are synthetic."""

from __future__ import annotations

import datetime as dt
import hashlib
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
STRANGER = {"X-Khandaq-Dev-User": "stranger@test"}
STATUSES = ["open", "triaged", "accepted_risk", "fixed", "false_positive"]


@pytest.fixture(scope="module")
def env():
    from khandaq import main, migrate
    from khandaq import models as m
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
    with Session(engine) as s:
        s.add(m.User(email="stranger@test", org_role="member"))
        s.commit()
    yield TestClient(app), engine
    engine.dispose()


def _engagement(client, name: str) -> str:
    r = client.post("/api/engagements", json={"name": name}, headers=OWNER)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _member(db, eng: str, role: str) -> dict:
    from khandaq import models as m

    email = f"{role}-{eng}@test"
    with Session(db) as s:
        user = m.User(email=email, org_role="member")
        s.add(user)
        s.flush()
        s.add(m.EngagementMember(engagement_id=eng, user_id=user.id, role=role))
        s.commit()
    return {"X-Khandaq-Dev-User": email}


def _finding(db, eng: str, title: str, *, dedup_of: str | None = None, severity="high") -> str:
    from khandaq import models as m

    with Session(db) as s:
        at = dt.datetime(2026, 12, 23, 10, 0, tzinfo=dt.UTC)
        run = m.Run(
            engagement_id=eng, adapter="echo", state="succeeded", started_at=at, ended_at=at
        )
        s.add(run)
        s.flush()
        finding = m.Finding(
            engagement_id=eng,
            run_id=run.id,
            fingerprint="sha256:" + hashlib.sha256(f"{title}-{run.id}".encode()).hexdigest(),
            canonical=dedup_of is None,
            dedup_of=dedup_of,
            rule_id="test.rule",
            title=title,
            severity=severity,
            body={"schema": "khandaq.finding/2", "x-khandaq": {"phase": "03-probing"}},
            created_at=at,
        )
        s.add(finding)
        s.commit()
        return finding.id


def _triage(client, eng: str, finding: str, status, *, note=None, headers=OWNER):
    body = {"status": status}
    if note is not None:
        body["note"] = note
    return client.patch(f"/api/engagements/{eng}/findings/{finding}", json=body, headers=headers)


def _inbox(client, eng: str, query: str = "", headers=OWNER):
    return client.get(f"/api/engagements/{eng}/findings{query}", headers=headers)


def _audits(db, eng: str) -> list[dict]:
    with db.begin() as conn:
        return list(
            conn.execute(
                text(
                    "SELECT detail FROM audit_log WHERE engagement_id = :e "
                    "AND action = 'finding.triaged' ORDER BY at, id"
                ),
                {"e": eng},
            ).scalars()
        )


def _state(db, eng: str) -> list:
    """Everything a refused triage must leave alone."""
    with db.begin() as conn:
        rows = conn.execute(
            text(
                "SELECT id, status, canonical, fingerprint, severity, body::text FROM findings "
                "WHERE engagement_id = :e ORDER BY id"
            ),
            {"e": eng},
        ).all()
        audits = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE engagement_id = :e"), {"e": eng}
        ).scalar_one()
    return [list(rows), audits]


def test_an_analyst_sets_each_status_and_it_is_audited(env):
    client, db = env
    eng = _engagement(client, "triage: each status")
    analyst = _member(db, eng, "analyst")
    finding = _finding(db, eng, "a finding")

    before = "open"
    for status in ["triaged", "accepted_risk", "fixed", "false_positive", "open"]:
        headers = analyst if status != "fixed" else OWNER
        r = _triage(client, eng, finding, status, headers=headers)
        assert r.status_code == 200, r.text
        assert r.json()["id"] == finding and r.json()["status"] == status
        assert [f["status"] for f in _inbox(client, eng).json()] == [status]
        assert _audits(db, eng)[-1] == {"finding_id": finding, "before": before, "after": status}
        before = status
    assert len(_audits(db, eng)) == 5

    # The reason is kept in the audit entry, trimmed, and is in no response.
    r = _triage(client, eng, finding, "false_positive", note="  the tool matched a comment  ")
    assert r.status_code == 200 and "note" not in r.json()
    assert "the tool matched" not in r.text
    assert _audits(db, eng)[-1] == {
        "finding_id": finding,
        "before": "open",
        "after": "false_positive",
        "note": "the tool matched a comment",
    }
    # The owner reads it where the audit log is read; the analyst's role does not reach that.
    audit = client.get(f"/api/engagements/{eng}/audit", headers=OWNER)
    assert audit.status_code == 200
    noted = [a["detail"] for a in audit.json() if a["detail"].get("note")]
    assert [d["note"] for d in noted] == ["the tool matched a comment"]
    assert client.get(f"/api/engagements/{eng}/audit", headers=analyst).status_code == 403
    # A blank note is no note.
    assert _triage(client, eng, finding, "open", note="   ").status_code == 200
    assert "note" not in _audits(db, eng)[-1]

    # The entry names who decided.
    with db.begin() as conn:
        actors = conn.execute(
            text(
                "SELECT u.email FROM audit_log a JOIN users u ON u.id = a.actor_user_id "
                "WHERE a.engagement_id = :e AND a.action = 'finding.triaged' ORDER BY a.at, a.id"
            ),
            {"e": eng},
        ).scalars()
        assert list(actors)[:3] == [analyst["X-Khandaq-Dev-User"]] * 2 + ["owner@test"]


def test_the_same_status_changes_nothing_and_writes_no_entry(env):
    client, db = env
    eng = _engagement(client, "triage: unchanged")
    finding = _finding(db, eng, "a finding")
    before = _state(db, eng)
    r = _triage(client, eng, finding, "open", note="still open")
    assert r.status_code == 200 and r.json()["status"] == "open"
    assert _state(db, eng) == before
    assert _triage(client, eng, finding, "fixed").status_code == 200
    assert _triage(client, eng, finding, "fixed").status_code == 200
    assert len(_audits(db, eng)) == 1


def test_only_an_analyst_or_owner_may_triage(env):
    client, db = env
    eng = _engagement(client, "triage: roles")
    finding = _finding(db, eng, "a finding")
    before = _state(db, eng)
    for refused in (_member(db, eng, "viewer"), _member(db, eng, "operator"), STRANGER):
        r = _triage(client, eng, finding, "fixed", headers=refused)
        assert r.status_code == 403, r.text
        # Reading stays open to members.
        if refused is not STRANGER:
            assert _inbox(client, eng, headers=refused).json()[0]["status"] == "open"
    assert _state(db, eng) == before
    assert _triage(client, eng, finding, "fixed", headers=_member(db, eng, "analyst")).is_success


@pytest.mark.parametrize(
    "body",
    [
        {"status": "closed"},
        {"status": "accepted-risk"},  # the stored spelling has an underscore
        {"status": "Open"},
        {"status": ""},
        {"status": None},
        {"status": 1},
        {},
        {"status": "fixed", "note": "x" * 501},
        {"status": "fixed", "note": "a\x00b"},
        {"status": "fixed", "note": 7},
    ],
)
def test_what_is_refused_writes_nothing(env, body):
    client, db = env
    eng = _engagement(client, "triage: refused")
    finding = _finding(db, eng, "a finding")
    before = _state(db, eng)
    r = client.patch(f"/api/engagements/{eng}/findings/{finding}", json=body, headers=OWNER)
    assert r.status_code == 422, r.text
    assert _state(db, eng) == before


@pytest.mark.parametrize(
    "raw",
    [
        b'{"status":"fixed","note":"a\\ud800b"}',  # an unpaired surrogate, as a JSON escape
        b'{"status":"fixed","note":"\\udfff"}',
        b'{"status":"fixed\\ud800"}',
        b'{"status":"\\ud800","note":"fine"}',
        # Refused by the request model, whose error repeats the input.
        b'{"status":"fixed","note":["\\ud800"]}',
        b'{"status":["\\ud800"]}',
        b'{"note":"\\ud800"}',
        b'{"\\ud800":"\\udfff","status":7}',
        # A number outside the floats, which a JSON response cannot carry either.
        b'{"status":1e400,"note":["\\ud800"]}',
        b'{"status":"fixed","note":NaN}',
    ],
)
def test_text_that_cannot_be_stored_is_a_422_and_never_a_500(env, raw):
    """PR #135 review: Postgres refuses an unpaired surrogate in JSONB, and a response that
    repeated it could not be encoded."""
    client, db = env
    eng = _engagement(client, "triage: surrogate")
    finding = _finding(db, eng, "a finding")
    before = _state(db, eng)
    r = client.patch(
        f"/api/engagements/{eng}/findings/{finding}",
        content=raw,
        headers={**OWNER, "Content-Type": "application/json"},
    )
    assert r.status_code == 422, r.text
    r.content.decode("utf-8")  # a body that is valid UTF-8
    assert "\\ud800" not in r.text and "\ud800" not in r.text
    assert isinstance(r.json()["detail"], str | list)
    assert _state(db, eng) == before


def test_another_engagements_finding_is_not_found(env):
    client, db = env
    eng = _engagement(client, "triage: mine")
    other = _engagement(client, "triage: theirs")
    theirs = _finding(db, other, "their finding")
    before = _state(db, other)
    assert _triage(client, eng, theirs, "fixed").status_code == 404
    assert _triage(client, eng, "fnd_missing", "fixed").status_code == 404
    assert _state(db, other) == before
    # A note of exactly the limit is taken.
    mine = _finding(db, eng, "my finding")
    assert _triage(client, eng, mine, "fixed", note="x" * 500).status_code == 200


def test_a_duplicate_names_its_canonical_finding(env):
    client, db = env
    eng = _engagement(client, "triage: duplicate")
    canonical = _finding(db, eng, "seen first")
    duplicate = _finding(db, eng, "seen again", dedup_of=canonical)
    before = _state(db, eng)
    r = _triage(client, eng, duplicate, "fixed")
    assert r.status_code == 409 and canonical in r.json()["detail"]
    assert _state(db, eng) == before
    assert _triage(client, eng, canonical, "fixed").status_code == 200
    # The inbox shows the canonical finding only, with its status.
    assert [(f["id"], f["status"]) for f in _inbox(client, eng).json()] == [(canonical, "fixed")]


def test_a_closed_engagement_takes_no_triage(env):
    client, db = env
    eng = _engagement(client, "triage: closed")
    finding = _finding(db, eng, "a finding")
    assert _triage(client, eng, finding, "triaged").status_code == 200
    assert client.post(f"/api/engagements/{eng}/close", headers=OWNER).status_code == 200
    before = _state(db, eng)
    r = _triage(client, eng, finding, "fixed")
    assert r.status_code == 409 and "closed" in r.json()["detail"]
    assert _state(db, eng) == before
    # Its record can still be read.
    assert _inbox(client, eng).json()[0]["status"] == "triaged"


def test_the_inbox_filters_by_status(env):
    client, db = env
    eng = _engagement(client, "triage: filter")
    ids = {
        name: _finding(db, eng, name, severity=sev)
        for name, sev in [("one", "high"), ("two", "high"), ("three", "low")]
    }
    assert _triage(client, eng, ids["two"], "fixed").status_code == 200
    assert _triage(client, eng, ids["three"], "fixed").status_code == 200

    def got(query: str) -> set:
        r = _inbox(client, eng, query)
        assert r.status_code == 200, r.text
        return {f["id"] for f in r.json()}

    assert got("") == set(ids.values())
    assert got("?status=open") == {ids["one"]}
    assert got("?status=fixed") == {ids["two"], ids["three"]}
    assert got("?status=fixed&severity=high") == {ids["two"]}
    assert got("?status=false_positive") == set()
    for unknown in ("closed", "false-positive", "OPEN", ""):
        assert _inbox(client, eng, f"?status={unknown}").status_code == 422, unknown


def test_a_triage_waits_for_a_run_storing_findings_and_holds_no_engagement_row_lock(env):
    """PR #135 review: triage and a run that merges into the same finding must not deadlock."""
    import threading

    from khandaq.ledger import lock_engagement

    client, db = env
    eng = _engagement(client, "triage: with a run")
    finding = _finding(db, eng, "a finding")
    answers: list = []

    # A run storing its findings holds the engagement's advisory lock and has touched the
    # finding it merges into.
    with Session(db) as run:
        lock_engagement(run, eng)
        run.execute(
            text("UPDATE findings SET body = body || '{\"merged\": true}'::jsonb WHERE id = :f"),
            {"f": finding},
        )
        triage = threading.Thread(
            target=lambda: answers.append(_triage(client, eng, finding, "fixed"))
        )
        triage.start()
        triage.join(timeout=1.0)
        assert triage.is_alive() and not answers  # it waits for the run
        # While it waits it holds nothing the run needs: the run's insert of a new finding takes
        # a key-share lock on the engagement row. With a row lock held by the triage this would
        # be the deadlock; with a short lock timeout it would fail here instead of hanging.
        run.execute(text("SET LOCAL lock_timeout = '2s'"))
        run.execute(
            text(
                "INSERT INTO findings (id, engagement_id, run_id, fingerprint, canonical, "
                "severity, body) SELECT 'fnd_inserted_' || :e, engagement_id, run_id, "
                "'sha256:' || md5(:e), true, 'low', '{}'::jsonb FROM findings WHERE id = :f"
            ),
            {"e": eng, "f": finding},
        )
        run.commit()
    triage.join(timeout=10.0)
    assert not triage.is_alive()
    assert answers[0].status_code == 200 and answers[0].json()["status"] == "fixed"
    # The run's merge and the triage both hold: neither overwrote the other.
    with db.begin() as conn:
        status, merged = conn.execute(
            text("SELECT status, body->>'merged' FROM findings WHERE id = :f"), {"f": finding}
        ).one()
    assert (status, merged) == ("fixed", "true")
    assert _audits(db, eng) == [{"finding_id": finding, "before": "open", "after": "fixed"}]


def test_triage_changes_only_the_status(env):
    client, db = env
    eng = _engagement(client, "triage: only the status")
    finding = _finding(db, eng, "a finding")
    other = _finding(db, eng, "another finding")
    (rows, audits), ledger = (
        _state(db, eng),
        client.get(f"/api/engagements/{eng}/ledger", headers=OWNER).json(),
    )
    assert _triage(client, eng, finding, "accepted_risk", note="accepted by the client").is_success
    after_rows, after_audits = _state(db, eng)
    assert after_audits == audits + 1
    changed = [(a, b) for a, b in zip(rows, after_rows, strict=True) if a != b]
    assert len(changed) == 1
    was, now = changed[0]
    assert was.id == now.id == finding and other != finding
    assert (was.status, now.status) == ("open", "accepted_risk")
    assert was[2:] == now[2:]  # canonical, fingerprint, severity and body as the run left them
    assert client.get(f"/api/engagements/{eng}/ledger", headers=OWNER).json() == ledger


def test_the_report_shows_the_status(env):
    client, db = env
    eng = _engagement(client, "triage: report")
    finding = _finding(db, eng, "a finding")
    assert _triage(client, eng, finding, "false_positive").status_code == 200
    report = client.get(f"/api/engagements/{eng}/report", headers=OWNER).json()
    assert [(f["id"], f["status"]) for f in report["findings"]] == [(finding, "false_positive")]


def test_the_statuses_are_the_ones_the_schema_and_the_bom_know(env):
    """A status the API can set must be storable and must not break the AI-BOM (spec 044)."""
    from khandaq import bom, findings

    _, db = env
    assert list(findings.STATUSES) == STATUSES
    assert set(bom._ANALYSIS_STATE) == set(findings.STATUSES)
    with db.begin() as conn:
        check = conn.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_findings_status'"
            )
        ).scalar_one()
    for status in STATUSES:
        assert f"'{status}'" in check
    assert check.count("'::text") == len(STATUSES)
