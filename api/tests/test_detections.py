"""Findings linked to imported spans as detections (spec 053), against Postgres.

Everything is synthetic: trace exports, runs and findings are written by the test, no real prompt
or telemetry.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")

OWNER = {"X-Khandaq-Dev-User": "owner@test"}
STRANGER = {"X-Khandaq-Dev-User": "stranger@test"}
VIEWER = {"X-Khandaq-Dev-User": "viewer@test"}
JSON = {"Content-Type": "application/json"}
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN_OK = "00f067aa0ba902b7"
SPAN_ERROR = "00f067aa0ba902b8"
SKIPPED_SPAN = "0000000000000001"
LANGFUSE_TRACE = "lf-trace-1"


def _ns(iso: str) -> str:
    at = dt.datetime.fromisoformat(iso).astimezone(dt.UTC)
    return str((int(at.timestamp()) * 1_000_000 + at.microsecond) * 1000)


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
        s.add(m.User(email="viewer@test", org_role="member"))
        s.commit()
    yield TestClient(app), engine
    engine.dispose()


# --- synthetic exports, engagements and findings -----------------------------------------------


def otel_export() -> dict:
    """An OTLP JSON export: one ok GenAI span, one error GenAI span, one skipped HTTP span."""
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "gw"}}]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "genai", "version": "1.0.0"},
                        "spans": [
                            {
                                "traceId": TRACE,
                                "spanId": SPAN_OK,
                                "name": "chat gpt-4o",
                                "startTimeUnixNano": _ns("2026-12-19T10:00:00+00:00"),
                                "endTimeUnixNano": _ns("2026-12-19T10:00:01.25+00:00"),
                                "attributes": [
                                    {"key": "gen_ai.system", "value": {"stringValue": "openai"}},
                                    {
                                        "key": "gen_ai.request.model",
                                        "value": {"stringValue": "gpt-4o"},
                                    },
                                ],
                                "status": {"code": 1},
                            },
                            {
                                "traceId": TRACE,
                                "spanId": SPAN_ERROR,
                                "parentSpanId": SPAN_OK,
                                "name": "chat gpt-4o-mini",
                                "startTimeUnixNano": _ns("2026-12-19T10:00:01.25+00:00"),
                                "endTimeUnixNano": _ns("2026-12-19T10:00:02+00:00"),
                                "attributes": [
                                    {"key": "gen_ai.system", "value": {"stringValue": "openai"}},
                                    {
                                        "key": "gen_ai.request.model",
                                        "value": {"stringValue": "gpt-4o-mini"},
                                    },
                                ],
                                "status": {"code": 2},
                            },
                            {
                                "traceId": TRACE,
                                "spanId": SKIPPED_SPAN,
                                "name": "HTTP GET /v1/chat",
                                "startTimeUnixNano": _ns("2026-12-19T10:00:00+00:00"),
                                "endTimeUnixNano": _ns("2026-12-19T10:00:02+00:00"),
                                "attributes": [
                                    {"key": "http.request.method", "value": {"stringValue": "GET"}}
                                ],
                            },
                        ],
                    }
                ],
            }
        ]
    }


def langfuse_trace(trace_id: str = LANGFUSE_TRACE) -> dict:
    return {
        "id": trace_id,
        "observations": [
            {
                "id": "obs-1",
                "type": "GENERATION",
                "name": "generation",
                "level": "DEFAULT",
                "startTime": "2026-12-19T11:00:00.000Z",
                "endTime": "2026-12-19T11:00:02.000Z",
                "model": "claude-test",
                "input": {"role": "user", "content": "synthetic"},
                "output": {"role": "assistant", "content": "synthetic"},
            }
        ],
    }


def _import(client, eng_id: str, payload: dict, headers: dict | None = None):
    return client.post(
        f"/api/engagements/{eng_id}/traces/import",
        content=json.dumps(payload).encode(),
        headers={**(OWNER if headers is None else headers), **JSON},
    )


def _engagement(client, db, name: str, *, viewer: bool = False) -> str:
    r = client.post("/api/engagements", json={"name": name}, headers=OWNER)
    assert r.status_code == 201, r.text
    eng_id = r.json()["id"]
    if viewer:
        with db.begin() as conn:
            viewer_id = conn.execute(
                text("SELECT id FROM users WHERE email = 'viewer@test'")
            ).scalar_one()
            conn.execute(
                text(
                    "INSERT INTO engagement_members (engagement_id, user_id, role) "
                    "VALUES (:e, :u, 'viewer')"
                ),
                {"e": eng_id, "u": viewer_id},
            )
    return eng_id


def _member(db, eng_id: str, email: str, role: str) -> dict:
    from khandaq import models as m

    with Session(db) as s:
        user = m.User(email=email, org_role="member")
        s.add(user)
        s.flush()
        s.add(m.EngagementMember(engagement_id=eng_id, user_id=user.id, role=role))
        s.commit()
    return {"X-Khandaq-Dev-User": email}


def _finding(
    db,
    eng_id: str,
    title: str,
    *,
    canonical: bool = True,
    dedup_of: str | None = None,
    rule_id: str = "test.rule",
) -> str:
    from khandaq import models as m

    with Session(db) as s:
        at = dt.datetime(2026, 12, 19, 10, 0, tzinfo=dt.UTC)
        run = m.Run(
            engagement_id=eng_id, adapter="echo", state="succeeded", started_at=at, ended_at=at
        )
        s.add(run)
        s.flush()
        finding = m.Finding(
            engagement_id=eng_id,
            run_id=run.id,
            fingerprint="sha256:" + hashlib.sha256(f"{title}-{run.id}".encode()).hexdigest(),
            canonical=canonical,
            dedup_of=dedup_of,
            rule_id=rule_id,
            title=title,
            severity="high",
            body={"schema": "khandaq.finding/2"},
            created_at=at,
        )
        s.add(finding)
        s.commit()
        return finding.id


def _ready(client, db, name: str, *, viewer: bool = False) -> tuple[str, str]:
    """An engagement with the OTel export imported and one canonical finding."""
    eng = _engagement(client, db, name, viewer=viewer)
    assert _import(client, eng, otel_export()).status_code == 201
    finding = _finding(db, eng, f"finding of {name}")
    return eng, finding


def _post(
    client,
    eng: str,
    finding: str,
    span: str = SPAN_OK,
    *,
    trace: str = TRACE,
    note=None,
    headers=None,
):
    body = {"finding_id": finding, "trace_id": trace, "span_id": span}
    if note is not None:
        body["note"] = note
    return client.post(
        f"/api/engagements/{eng}/detections",
        json=body,
        headers={**(OWNER if headers is None else headers)},
    )


def _detections(db, eng: str) -> int:
    with db.begin() as conn:
        return conn.execute(
            text("SELECT count(*) FROM incident_detections WHERE engagement_id = :e"), {"e": eng}
        ).scalar_one()


def _audits(db, eng: str, action: str) -> list[dict]:
    with db.begin() as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT detail FROM audit_log "
                    "WHERE engagement_id = :e AND action = :a ORDER BY at, id"
                ),
                {"e": eng, "a": action},
            )
            .scalars()
            .all()
        )
    return list(rows)


# --- recording ---------------------------------------------------------------------------------


def test_a_detection_links_a_canonical_finding_and_an_imported_span(env):
    client, db = env
    eng, finding = _ready(client, db, "det-link")
    r = _post(client, eng, finding, SPAN_ERROR, note="  seen at 10:00  ")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["detection_id"].startswith("det_")
    assert body["engagement_id"] == eng
    assert body["finding_id"] == finding
    assert body["trace_id"] == TRACE
    assert body["span_id"] == SPAN_ERROR
    assert body["note"] == "seen at 10:00"
    assert body["detected_by_email"] == "owner@test"
    assert body["detected_at"].endswith("Z") or body["detected_at"].endswith("+00:00")
    assert _detections(db, eng) == 1
    audits = _audits(db, eng, "detection.recorded")
    assert len(audits) == 1
    assert set(audits[0]) == {"detection_id", "finding_id", "trace_id", "span_id"}
    assert audits[0]["detection_id"] == body["detection_id"]
    assert "seen at 10:00" not in json.dumps(audits[0])


def test_a_detection_returns_the_span_and_the_finding_fields(env):
    client, db = env
    eng, finding = _ready(client, db, "det-fields")
    r = _post(client, eng, finding, SPAN_ERROR)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["rule_id"] == "test.rule"
    assert body["title"] == "finding of det-fields"
    assert body["span_name"] == "chat gpt-4o-mini"
    assert body["span_status"] == "error"
    assert body["span_model"] == "gpt-4o-mini"
    assert body["span_started_at"] == "2026-12-19T10:00:01.250000Z"
    assert body["note"] is None


def test_a_duplicate_or_another_engagements_finding_or_span_is_refused_and_stores_nothing(env):
    client, db = env
    eng, finding = _ready(client, db, "det-refuse")
    other, other_finding = _ready(client, db, "det-other")
    assert _import(client, other, langfuse_trace()).status_code == 201

    unknown_finding = _post(client, eng, "fnd_does_not_exist")
    assert unknown_finding.status_code == 404 and "finding" in unknown_finding.json()["detail"]
    other_finding_refused = _post(client, eng, other_finding)
    assert other_finding_refused.status_code == 404
    unknown_span = _post(client, eng, finding, "ffffffffffffffff")
    assert unknown_span.status_code == 404 and "span" in unknown_span.json()["detail"]
    skipped = _post(client, eng, finding, SKIPPED_SPAN)
    assert skipped.status_code == 404  # the HTTP span was never stored
    other_span = _post(client, eng, finding, trace=LANGFUSE_TRACE, span="obs-1")
    assert other_span.status_code == 404
    assert _detections(db, eng) == 0
    assert _audits(db, eng, "detection.recorded") == []


def test_a_duplicate_finding_cannot_be_linked(env):
    client, db = env
    eng, finding = _ready(client, db, "det-dup")
    dup = _finding(db, eng, "dup of det-dup", canonical=False, dedup_of=finding)
    r = _post(client, eng, dup)
    assert r.status_code == 422, r.text
    assert finding in r.json()["detail"]
    assert _detections(db, eng) == 0


@pytest.mark.parametrize(
    "field,value",
    [
        ("finding_id", ""),
        ("finding_id", "   "),
        ("finding_id", "a\x00b"),
        ("trace_id", ""),
        ("trace_id", " \t "),
        ("trace_id", "ab\x00cd"),
        ("span_id", ""),
        ("span_id", "  "),
        ("span_id", "00\x0000"),
    ],
)
def test_a_blank_or_nul_id_is_refused_and_never_a_500(env, field, value):
    client, db = env
    eng, finding = _ready(client, db, f"det-bad-{field}-{len(value)}")
    body = {"finding_id": finding, "trace_id": TRACE, "span_id": SPAN_OK}
    body[field] = value
    r = client.post(f"/api/engagements/{eng}/detections", json=body, headers=OWNER)
    assert r.status_code == 422, r.text
    assert _detections(db, eng) == 0


def test_the_note_is_trimmed_blank_is_null_and_an_over_long_or_nul_note_is_refused(env):
    client, db = env
    eng, f1 = _ready(client, db, "det-note")
    f2 = _finding(db, eng, "second")
    f3 = _finding(db, eng, "third")
    f4 = _finding(db, eng, "fourth")

    blank = _post(client, eng, f1, SPAN_OK, note="   \t ")
    assert blank.status_code == 201 and blank.json()["note"] is None
    trimmed = _post(client, eng, f2, SPAN_OK, note="  keeps the words  ")
    assert trimmed.status_code == 201 and trimmed.json()["note"] == "keeps the words"
    too_long = _post(client, eng, f3, SPAN_OK, note="x" * 2001)
    assert too_long.status_code == 422 and "2000" in too_long.json()["detail"]
    with_nul = _post(client, eng, f4, SPAN_OK, note="nul\x00here")
    assert with_nul.status_code == 422
    exactly = _post(client, eng, f4, SPAN_OK, note="y" * 2000)
    assert exactly.status_code == 201 and len(exactly.json()["note"]) == 2000
    assert _detections(db, eng) == 3


def test_a_second_link_of_the_same_pair_is_refused(env):
    client, db = env
    eng, finding = _ready(client, db, "det-twice")
    first = _post(client, eng, finding)
    assert first.status_code == 201
    second = _post(client, eng, finding, note="again")
    assert second.status_code == 409, second.text
    assert _detections(db, eng) == 1
    assert len(_audits(db, eng, "detection.recorded")) == 1


def test_an_uppercase_otel_trace_id_links_the_stored_span_and_records_it(env):
    client, db = env
    eng, finding = _ready(client, db, "det-case")
    assert _import(client, eng, langfuse_trace()).status_code == 201
    upper = _post(client, eng, finding, trace=TRACE.upper())
    assert upper.status_code == 201, upper.text
    assert upper.json()["trace_id"] == TRACE
    other_trace = _post(client, eng, finding, span=SPAN_ERROR, trace=TRACE.upper())
    assert other_trace.status_code == 201 and other_trace.json()["trace_id"] == TRACE
    # A Langfuse id is compared as given.
    lower = _post(client, eng, finding, trace=LANGFUSE_TRACE, span="obs-1")
    assert lower.status_code == 201 and lower.json()["trace_id"] == LANGFUSE_TRACE
    upper_lf = _post(client, eng, finding, trace=LANGFUSE_TRACE.upper(), span="obs-1")
    assert upper_lf.status_code == 404


def test_case_variant_trace_ids_resolve_exactly_or_are_refused(env):
    client, db = env
    eng, f1 = _ready(client, db, "det-case-variant")
    f2 = _finding(db, eng, "second of det-case-variant")
    f3 = _finding(db, eng, "third of det-case-variant")
    upper = TRACE.upper()
    # Two Langfuse traces whose 32-hex ids differ only by case, each with observation obs-1.
    assert _import(client, eng, langfuse_trace(TRACE)).status_code == 201
    assert _import(client, eng, langfuse_trace(upper)).status_code == 201

    exact_lower = _post(client, eng, f1, trace=TRACE, span="obs-1")
    assert exact_lower.status_code == 201, exact_lower.text
    assert exact_lower.json()["trace_id"] == TRACE
    exact_upper = _post(client, eng, f2, trace=upper, span="obs-1")
    assert exact_upper.status_code == 201, exact_upper.text
    assert exact_upper.json()["trace_id"] == upper
    mixed = TRACE[:1] + TRACE[1:2].upper() + TRACE[2:]
    assert mixed not in (TRACE, upper)
    ambiguous = _post(client, eng, f3, trace=mixed, span="obs-1")
    assert ambiguous.status_code == 422, ambiguous.text
    assert "several stored traces" in ambiguous.json()["detail"]
    assert len(client.get(f"/api/engagements/{eng}/detections", headers=OWNER).json()) == 2


# --- listing -----------------------------------------------------------------------------------


def test_the_detections_list_is_newest_first_filtered_and_bounded(env):
    client, db = env
    eng, finding = _ready(client, db, "det-list", viewer=True)
    second = _finding(db, eng, "second of det-list")
    a = _post(client, eng, finding, SPAN_OK)
    b = _post(client, eng, finding, SPAN_ERROR)
    c = _post(client, eng, second, SPAN_OK)
    assert [a.status_code, b.status_code, c.status_code] == [201, 201, 201]

    listed = client.get(f"/api/engagements/{eng}/detections", headers=VIEWER)
    assert listed.status_code == 200, listed.text
    ids = [d["detection_id"] for d in listed.json()]
    assert ids == [c.json()["detection_id"], b.json()["detection_id"], a.json()["detection_id"]]

    only_first = client.get(
        f"/api/engagements/{eng}/detections", params={"finding_id": finding}, headers=VIEWER
    )
    assert {d["detection_id"] for d in only_first.json()} == {
        a.json()["detection_id"],
        b.json()["detection_id"],
    }
    limited = client.get(f"/api/engagements/{eng}/detections", params={"limit": 1}, headers=VIEWER)
    assert [d["detection_id"] for d in limited.json()] == [c.json()["detection_id"]]
    other = _ready(client, db, "det-list-other")[0]
    unknown = client.get(
        f"/api/engagements/{eng}/detections", params={"finding_id": "fnd_unknown"}, headers=VIEWER
    )
    assert unknown.status_code == 200 and unknown.json() == []
    assert client.get(f"/api/engagements/{other}/detections", headers=OWNER).json() == []


@pytest.mark.parametrize("limit", ["0", "501", "-1", "abc", "1.5"])
def test_the_list_refuses_an_out_of_range_or_non_integer_limit(env, limit):
    client, db = env
    eng, _ = _ready(client, db, "det-limit", viewer=True)
    r = client.get(f"/api/engagements/{eng}/detections", params={"limit": limit}, headers=VIEWER)
    assert r.status_code == 422, r.text


def test_the_list_refuses_a_blank_or_nul_finding_filter_and_never_a_500(env):
    client, db = env
    eng, _ = _ready(client, db, "det-filter", viewer=True)
    for value in ("", "   ", "a\x00b"):
        r = client.get(
            f"/api/engagements/{eng}/detections", params={"finding_id": value}, headers=VIEWER
        )
        assert r.status_code == 422, (value, r.text)


# --- removing ----------------------------------------------------------------------------------


def test_deleting_a_detection_removes_it_audits_it_and_a_second_delete_is_404(env):
    client, db = env
    eng, finding = _ready(client, db, "det-delete")
    other, _ = _ready(client, db, "det-delete-other")
    made = _post(client, eng, finding, note="to remove")
    assert made.status_code == 201
    did = made.json()["detection_id"]

    cross = client.delete(f"/api/engagements/{other}/detections/{did}", headers=OWNER)
    assert cross.status_code == 404
    removed = client.delete(f"/api/engagements/{eng}/detections/{did}", headers=OWNER)
    assert removed.status_code == 204, removed.text
    assert _detections(db, eng) == 0
    again = client.delete(f"/api/engagements/{eng}/detections/{did}", headers=OWNER)
    assert again.status_code == 404
    audits = _audits(db, eng, "detection.removed")
    assert len(audits) == 1
    assert audits[0] == {
        "detection_id": did,
        "finding_id": finding,
        "trace_id": TRACE,
        "span_id": SPAN_OK,
    }
    assert "to remove" not in json.dumps(audits[0])


# --- closed engagement, roles ------------------------------------------------------------------


def test_a_closed_engagement_takes_no_detection_and_no_removal(env):
    client, db = env
    eng, finding = _ready(client, db, "det-closed")
    first = _post(client, eng, finding)
    assert first.status_code == 201
    did = first.json()["detection_id"]
    second_finding = _finding(db, eng, "second of det-closed")
    assert client.post(f"/api/engagements/{eng}/close", headers=OWNER).status_code == 200

    refused = _post(client, eng, second_finding, SPAN_ERROR)
    assert refused.status_code == 409, refused.text
    removal = client.delete(f"/api/engagements/{eng}/detections/{did}", headers=OWNER)
    assert removal.status_code == 409, removal.text
    assert _detections(db, eng) == 1
    assert len(_audits(db, eng, "detection.recorded")) == 1
    assert _audits(db, eng, "detection.removed") == []
    # What was recorded before the close stays readable.
    listed = client.get(f"/api/engagements/{eng}/detections", headers=OWNER)
    assert listed.status_code == 200 and len(listed.json()) == 1


def test_a_close_that_lands_during_the_write_refuses_it(env, monkeypatch):
    from khandaq import detections as logic
    from khandaq.ledger import lock_engagement as real_lock

    client, db = env
    eng, finding = _ready(client, db, "det-close-race")

    def closer(session, engagement_id):
        with db.begin() as conn:
            conn.execute(
                text("UPDATE engagements SET state = 'closed' WHERE id = :e"), {"e": engagement_id}
            )
        real_lock(session, engagement_id)

    monkeypatch.setattr(logic, "lock_engagement", closer)
    refused = _post(client, eng, finding)
    assert refused.status_code == 409, refused.text
    assert _detections(db, eng) == 0
    assert _audits(db, eng, "detection.recorded") == []


def test_a_viewer_reads_but_cannot_record_or_remove_and_a_stranger_is_refused(env):
    client, db = env
    eng, finding = _ready(client, db, "det-roles", viewer=True)
    owner_made = _post(client, eng, finding)
    assert owner_made.status_code == 201
    did = owner_made.json()["detection_id"]

    assert client.get(f"/api/engagements/{eng}/detections", headers=VIEWER).status_code == 200
    viewer_post = _post(client, eng, finding, SPAN_ERROR, headers=VIEWER)
    assert viewer_post.status_code == 403, viewer_post.text
    viewer_delete = client.delete(f"/api/engagements/{eng}/detections/{did}", headers=VIEWER)
    assert viewer_delete.status_code == 403, viewer_delete.text
    assert client.get(f"/api/engagements/{eng}/detections", headers=STRANGER).status_code == 403
    assert _post(client, eng, finding, SPAN_ERROR, headers=STRANGER).status_code == 403
    assert (
        client.delete(f"/api/engagements/{eng}/detections/{did}", headers=STRANGER).status_code
        == 403
    )
    assert client.get("/api/engagements/eng_missing/detections", headers=OWNER).status_code == 404
    assert _detections(db, eng) == 1


def test_an_operator_records_and_removes_a_detection(env):
    client, db = env
    eng, finding = _ready(client, db, "det-operator")
    operator = _member(db, eng, "operator@test", "operator")
    made = _post(client, eng, finding, headers=operator)
    assert made.status_code == 201, made.text
    assert made.json()["detected_by_email"] == "operator@test"
    removed = client.delete(
        f"/api/engagements/{eng}/detections/{made.json()['detection_id']}", headers=operator
    )
    assert removed.status_code == 204, removed.text
    assert _detections(db, eng) == 0


def test_the_audit_entries_carry_the_ids_and_never_the_note(env):
    client, db = env
    eng, finding = _ready(client, db, "det-audit")
    note = "SYNTHETIC-NOTE that must not reach the audit log"
    made = _post(client, eng, finding, note=note)
    assert made.status_code == 201
    did = made.json()["detection_id"]
    assert (
        client.delete(f"/api/engagements/{eng}/detections/{did}", headers=OWNER).status_code == 204
    )
    recorded = _audits(db, eng, "detection.recorded")
    removed = _audits(db, eng, "detection.removed")
    assert len(recorded) == 1 and len(removed) == 1
    for detail in (recorded[0], removed[0]):
        assert set(detail) == {"detection_id", "finding_id", "trace_id", "span_id"}
        assert detail["detection_id"] == did
    assert note not in json.dumps(recorded + removed)
    with db.begin() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM audit_log WHERE detail::text LIKE '%SYNTHETIC-NOTE%'")
            ).scalar_one()
            == 0
        )
