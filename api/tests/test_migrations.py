"""Upgrading an install that predates migration 0003 (code review).

Dedup used to run only within one run, so existing databases can hold several canonical findings
with the same fingerprint. 0003 must link them to the earliest, keep every piece of evidence and
tool attribution visible on that row, and build its unique index — never fail the boot.
"""

from __future__ import annotations

import json
import os

import pytest
from sqlalchemy import create_engine, inspect, text

TEST_URL = os.environ.get("KHANDAQ_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not TEST_URL, reason="KHANDAQ_TEST_DATABASE_URL not set")


def _body(tool: str, evidence: list[str], also: list[str] | None = None) -> str:
    xk: dict = {"evidence": evidence}
    if also is not None:
        xk["also_found_by"] = also
    return json.dumps({"source": {"tool": tool}, "x-khandaq": xk})


def test_0003_merges_and_links_pre_existing_duplicates():
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0002_sessions")  # a pre-review install

    rows = [  # (id, run, created_at, body): three sightings of one issue, one unrelated finding
        ("f0", "r1", "2026-01-01", _body("garak", ["ev_a"])),
        ("f1", "r2", "2026-01-02", _body("pyrit", ["ev_b", "ev_a"])),
        ("f2", "r3", "2026-01-03", _body("garak", ["ev_c"], also=["promptfoo"])),
        ("g0", "r1", "2026-01-01", _body("garak", ["ev_z"])),
    ]
    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('u', 'u@test')"))
        conn.execute(
            text("INSERT INTO engagements (id, name, owner_user_id) VALUES ('e', 'x', 'u')")
        )
        for run in ("r1", "r2", "r3"):
            conn.execute(
                text("INSERT INTO runs (id, engagement_id, adapter) VALUES (:r, 'e', 'echo')"),
                {"r": run},
            )
        for fid, run, ts, body in rows:
            conn.execute(
                text(
                    "INSERT INTO findings (id, engagement_id, run_id, fingerprint, canonical, "
                    "severity, body, created_at) VALUES (:i, 'e', :r, :fp, true, 'high', "
                    "CAST(:b AS jsonb), :ts)"
                ),
                {
                    "i": fid,
                    "r": run,
                    "fp": "fp1" if fid.startswith("f") else "fp2",
                    "b": body,
                    "ts": ts,
                },
            )

    migrate.upgrade(url=TEST_URL, revision="0003_append_only")  # the boot that must not fail

    with eng.connect() as conn:
        found = {
            r.id: r
            for r in conn.execute(text("SELECT id, canonical, dedup_of, body FROM findings")).all()
        }
        revision = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
    eng.dispose()

    assert revision == "0003_append_only"
    assert found["f0"].canonical and not found["f1"].canonical and not found["f2"].canonical
    assert found["f1"].dedup_of == found["f2"].dedup_of == "f0"
    kept = found["f0"].body["x-khandaq"]
    assert sorted(kept["evidence"]) == ["ev_a", "ev_b", "ev_c"]  # nothing vanished from the views
    assert sorted(kept["also_found_by"]) == ["promptfoo", "pyrit"]  # not garak: it is the source
    # A finding without duplicates is left exactly as it was.
    assert found["g0"].canonical and found["g0"].body["x-khandaq"] == {"evidence": ["ev_z"]}


# --- 0004: fingerprint recipe v2 (ADR-0013) ------------------------------------------------------

# Values the core produced under the v1 recipe (computed with the pre-ADR-0013 wheel), so the
# downgrade's Python v1 recipe is pinned against the real old implementation.
_V1_PINNED = {
    "mapped": "sha256:d0ff90d4025381e128a6fcdb13b32361703c30cfc254a6cd4e849970d4df2cbe",
    "unmapped": "sha256:46fa20a57c85690a2ed7a3ec2595a84733411ae831a2a47b75ba74e85b4638a6",
}


def _v1_pin_body(mapped: bool) -> dict:
    mappings = [
        {"framework": "owasp-llm-2026", "id": "LLM01"},
        {"framework": "atlas", "id": "AML.T0051"},
        {"framework": "atlas", "id": "AML.T0051"},
    ]
    return {
        "schema": "khandaq.finding/1",
        "engagement_id": "e",
        "run_id": "r1",
        "rule_id": "garak.promptinject.hijack",
        "severity": "high",
        "source": {"tool": "garak", "version": "0.17.0"},
        "target_ref": "tgt_\u00fc",
        "locations": (
            [{"logicalLocations": [{"fullyQualifiedName": "probe \u00fc"}]}] if mapped else []
        ),
        "x-khandaq": {"phase": "04", "mappings": mappings if mapped else [], "evidence": []},
    }


def _load_0004():
    import importlib

    return importlib.import_module("khandaq.migrations.versions.0004_fingerprint_v2")


def test_0004_downgrade_recipe_matches_the_old_core():
    m = _load_0004()
    assert m._v1(_v1_pin_body(True)) == _V1_PINNED["mapped"]
    assert m._v1(_v1_pin_body(False)) == _V1_PINNED["unmapped"]


def _finding(rule: str, run: str, mappings: list[tuple[str, str]], evidence: list[str], **extra):
    xk = {
        "phase": "04-prompt-injection",
        "mappings": [{"framework": f, "id": i} for f, i in mappings],
        "evidence": evidence,
        **extra,
    }
    return {
        "schema": "khandaq.finding/1",
        "engagement_id": "e",
        "run_id": run,
        "rule_id": rule,
        "severity": "high",
        "source": {"tool": "garak", "version": "0.17.0"},
        "target_ref": "t",
        "locations": [{"logicalLocations": [{"fullyQualifiedName": rule}]}],
        "x-khandaq": xk,
    }


def test_0004_refingerprints_and_rebuilds_dedup_links():
    import khandaq_core as kc

    from khandaq import migrate

    m = _load_0004()
    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0003_append_only")  # a v1 install

    llm01 = [("owasp-llm-2026", "LLM01")]
    llm02 = [("owasp-llm-2026", "LLM02")]
    llm02_curated = [("owasp-llm-2025", "LLM02"), ("owasp-llm-2026", "LLM02")]
    # Same location for the split pair, so v1 (mappings + target + location) really merged them.
    hijack = _finding("garak.promptinject.hijack", "r1", llm01, ["ev1", "ev2"])
    dan = _finding("garak.dan.dan_11", "r2", llm01, ["ev2"])
    dan["locations"] = hijack["locations"]
    rows = [
        # split: v1 merged two distinct rules because they shared a mapping set
        ("a0", "r1", "2026-01-01", True, None, "open", hijack),
        ("a1", "r2", "2026-01-02", False, "a0", "open", dan),
        # merge: one issue, re-fingerprinted under v1 by a mapping edit; the later row was triaged
        (
            "b0",
            "r1",
            "2026-01-01",
            True,
            None,
            "open",
            _finding("garak.leakreplay", "r1", llm02, ["ev4"]),
        ),
        (
            "b1",
            "r2",
            "2026-01-02",
            True,
            None,
            "accepted_risk",
            _finding("garak.leakreplay", "r2", llm02_curated, ["ev5"]),
        ),
        # unchanged: a group v2 agrees with; its body is left exactly as it was
        (
            "c0",
            "r1",
            "2026-01-01",
            True,
            None,
            "open",
            _finding("garak.xss", "r1", [], ["ev6", "ev7"], also_found_by=["pyrit"]),
        ),
        ("c1", "r2", "2026-01-02", False, "c0", "open", _finding("garak.xss", "r2", [], ["ev7"])),
    ]
    evidence = [
        ("ev1", "r1"),
        ("ev2", "r2"),
        ("ev4", "r1"),
        ("ev5", "r2"),
        ("ev6", "r1"),
        ("ev7", "r2"),
    ]
    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('u', 'u@test')"))
        conn.execute(
            text("INSERT INTO engagements (id, name, owner_user_id) VALUES ('e', 'x', 'u')")
        )
        for run in ("r1", "r2"):
            conn.execute(
                text("INSERT INTO runs (id, engagement_id, adapter) VALUES (:r, 'e', 'garak')"),
                {"r": run},
            )
        for eid, run in evidence:
            conn.execute(
                text(
                    "INSERT INTO evidence (id, engagement_id, run_id, kind, object_key, sha256) "
                    "VALUES (:i, 'e', :r, 'transcript', :k, :h)"
                ),
                {"i": eid, "r": run, "k": f"e/{run}/{eid}", "h": "sha256:" + "0" * 64},
            )
        for fid, run, ts, canonical, dedup_of, status, body in rows:
            conn.execute(
                text(
                    "INSERT INTO findings (id, engagement_id, run_id, fingerprint, canonical, "
                    "dedup_of, status, severity, body, created_at) VALUES (:i, 'e', :r, :fp, :c, "
                    ":d, :s, 'high', CAST(:b AS jsonb), :ts)"
                ),
                {
                    "i": fid,
                    "r": run,
                    "fp": m._v1(body),
                    "c": canonical,
                    "d": dedup_of,
                    "s": status,
                    "b": json.dumps(body),
                    "ts": ts,
                },
            )
    before_c0 = rows[4][6]

    migrate.upgrade(url=TEST_URL, revision="0004_fingerprint_v2")

    with eng.connect() as conn:
        found = {
            r.id: r
            for r in conn.execute(
                text("SELECT id, fingerprint, canonical, dedup_of, status, body FROM findings")
            ).all()
        }
        audit = (
            conn.execute(
                text("SELECT detail FROM audit_log WHERE action = 'findings.refingerprinted'")
            )
            .scalars()
            .all()
        )
        revision = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        index = conn.execute(
            text(
                "SELECT indexdef FROM pg_indexes "
                "WHERE indexname = 'uq_findings_canonical_fingerprint'"
            )
        ).scalar()

    assert revision == "0004_fingerprint_v2"
    assert index is not None and "WHERE canonical" in index
    for row in found.values():
        assert row.fingerprint == kc.fingerprint(json.dumps(row.body)) == row.body["fingerprint"]
        assert row.body["schema"] == "khandaq.finding/2"

    # split: both rules are canonical again, each with only the evidence of its own run
    assert found["a0"].canonical and found["a1"].canonical and found["a1"].dedup_of is None
    assert found["a0"].body["x-khandaq"]["evidence"] == ["ev1"]
    assert found["a1"].body["x-khandaq"]["evidence"] == ["ev2"]

    # merge: the earliest row is canonical, holds both runs' evidence, and keeps the triage
    assert found["b0"].canonical and not found["b1"].canonical
    assert found["b1"].dedup_of == "b0"
    assert found["b0"].body["x-khandaq"]["evidence"] == ["ev4", "ev5"]
    assert found["b0"].status == "accepted_risk"

    # unchanged: the body is as it was, apart from fingerprint and schema id
    c0 = dict(found["c0"].body)
    assert found["c0"].canonical and found["c1"].dedup_of == "c0"
    assert {k: v for k, v in c0.items() if k not in ("fingerprint", "schema")} == {
        k: v for k, v in before_c0.items() if k != "schema"
    }

    assert len(audit) == 1
    assert audit[0]["canonical_before"] == 4 and audit[0]["canonical_after"] == 4
    assert audit[0]["groups_regrouped"] == 3  # a0, a1 (split) and b0 (merge)

    # Downgrade restores the v1 recipe and its grouping.
    migrate.downgrade(url=TEST_URL, revision="0003_append_only")
    with eng.connect() as conn:
        back = {
            r.id: r
            for r in conn.execute(
                text("SELECT id, fingerprint, canonical, dedup_of, body FROM findings")
            ).all()
        }
    eng.dispose()
    for row in back.values():
        assert row.fingerprint == m._v1(row.body)
        assert row.body["schema"] == "khandaq.finding/1"
    assert back["a1"].dedup_of == "a0" and back["c1"].dedup_of == "c0"
    assert back["b0"].canonical and back["b1"].canonical


# --- 0005: ledger entry format (ADR-0014) ---------------------------------------------------------


def _v1_entry_hash(seq: int, evidence_hash: str, prev_hash: str | None) -> str:
    """The format-1 entry hash, as the pre-ADR-0014 core computed it."""
    import hashlib

    data = f"{seq}\0{evidence_hash}\0{prev_hash or ''}".encode()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def test_0005_keeps_existing_chains_verifiable_and_refuses_downgrade_after_use():
    from sqlalchemy.orm import Session

    from khandaq import ledger as ledger_svc
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0004_fingerprint_v2")  # a pre-ADR-0014 install

    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('u', 'u@test')"))
        conn.execute(
            text("INSERT INTO engagements (id, name, owner_user_id) VALUES ('e', 'x', 'u')")
        )
        conn.execute(
            text("INSERT INTO runs (id, engagement_id, adapter) VALUES ('r', 'e', 'echo')")
        )
        prev = None
        for seq in (1, 2):
            sha = f"sha256:{seq:064x}"
            entry = _v1_entry_hash(seq, sha, prev)
            conn.execute(
                text(
                    "INSERT INTO evidence (id, engagement_id, run_id, kind, object_key, sha256) "
                    "VALUES (:i, 'e', 'r', 'raw', :k, :s)"
                ),
                {"i": f"ev{seq}", "k": f"e/r/{seq}", "s": sha},
            )
            conn.execute(
                text(
                    "INSERT INTO ledger_entries (id, engagement_id, seq, evidence_id, entry_hash, "
                    "prev_hash) VALUES (:i, 'e', :q, :ev, :h, :p)"
                ),
                {"i": f"led{seq}", "q": seq, "ev": f"ev{seq}", "h": entry, "p": prev},
            )
            prev = entry

    migrate.upgrade(url=TEST_URL)

    with Session(eng) as s:
        status = ledger_svc.chain_status(s, "e")
        assert status["verify"]["ok"] is True, status["verify"]
        assert [e["format"] for e in status["entries"]] == [1, 1]
        ledger_svc.seal_evidence(
            s,
            engagement_id="e",
            run_id="r",
            kind="raw",
            object_key="e/r/3",
            sha256=f"sha256:{3:064x}",
        )
        s.commit()
        status = ledger_svc.chain_status(s, "e")
        assert status["verify"]["ok"] is True, status["verify"]
        assert [e["format"] for e in status["entries"]] == [1, 1, 2]

    with pytest.raises(RuntimeError, match="format 2"):
        migrate.downgrade(url=TEST_URL, revision="0004_fingerprint_v2")
    eng.dispose()


# --- 0010: alert channels (spec 022) -------------------------------------------------------------


def _alert_row(s, channel: str = "webhook"):
    import datetime as dt

    from khandaq import models as m

    user = m.User(email=f"mig-{channel}@test")
    s.add(user)
    s.flush()
    eng = m.Engagement(name="mig", owner_user_id=user.id)
    s.add(eng)
    s.flush()
    tgt = m.Target(engagement_id=eng.id, type="llm_endpoint", spec={"host": "gw.acme.test"})
    s.add(tgt)
    s.flush()
    now = dt.datetime.now(dt.UTC)
    cmp = m.Campaign(
        engagement_id=eng.id,
        name="weekly",
        adapter="echo",
        target_id=tgt.id,
        interval_minutes=60,
        next_run_at=now,
    )
    s.add(cmp)
    s.flush()
    # In SQL, with the columns every revision has: this helper also runs on downgraded schemas,
    # which lack the columns later migrations add to `runs`.
    run_id = m.new_id("run")
    s.execute(
        text("INSERT INTO runs (id, engagement_id, adapter) VALUES (:r, :e, 'echo')"),
        {"r": run_id, "e": eng.id},
    )
    diff = m.CampaignDiff(campaign_id=cmp.id, run_id=run_id, baseline=False)
    s.add(diff)
    s.flush()
    return dict(
        engagement_id=eng.id,
        campaign_id=cmp.id,
        diff_id=diff.id,
        payload={},
        next_attempt_at=now,
    )


def test_0010_keeps_alerts_as_webhook_rows_and_allows_one_row_per_channel():
    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import Session

    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0009_alert_outbox")  # a spec 017 install
    with eng.begin() as conn:
        cols = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'alert_outbox'"
                )
            )
        ]
        assert "channel" not in cols
    with Session(eng) as s:
        row = _alert_row(s)
        s.commit()
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO alert_outbox (id, engagement_id, campaign_id, diff_id, payload, "
                "next_attempt_at) VALUES ('alr_old', :e, :c, :d, '{}', now())"
            ),
            {"e": row["engagement_id"], "c": row["campaign_id"], "d": row["diff_id"]},
        )

    migrate.upgrade(url=TEST_URL)
    with eng.begin() as conn:
        channel = conn.execute(text("SELECT channel FROM alert_outbox WHERE id = 'alr_old'"))
        assert channel.scalar() == "webhook"
    insert = text(
        "INSERT INTO alert_outbox (id, engagement_id, campaign_id, diff_id, channel, payload, "
        "next_attempt_at) VALUES (:id, :e, :c, :d, :ch, '{}', now())"
    )
    args = {"e": row["engagement_id"], "c": row["campaign_id"], "d": row["diff_id"]}
    with eng.begin() as conn:  # the same diff may now have an email row...
        conn.execute(insert, {**args, "id": "alr_mail", "ch": "email"})
    with pytest.raises(IntegrityError), eng.begin() as conn:  # ...but not a second webhook row
        conn.execute(insert, {**args, "id": "alr_dup", "ch": "webhook"})
    with pytest.raises(IntegrityError), eng.begin() as conn:  # and no unknown channel
        conn.execute(insert, {**args, "id": "alr_sms", "ch": "sms"})

    # Email history cannot be dropped by a downgrade.
    with pytest.raises(RuntimeError, match="email alerts"):
        migrate.downgrade(url=TEST_URL, revision="0009_alert_outbox")
    eng.dispose()


def test_0014_adds_the_docker_daemon_column_an_upgraded_install_lacks():
    from sqlalchemy.orm import Session

    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0013_target_artefacts")  # a spec 034 install
    assert "docker_daemon" not in {c["name"] for c in inspect(eng).get_columns("runs")}
    with Session(eng) as s:
        engagement_id = _alert_row(s)["engagement_id"]
        s.execute(
            text(
                "INSERT INTO runs (id, engagement_id, adapter, state) VALUES "
                "('run_live', :e, 'garak', 'running'), ('run_done', :e, 'garak', 'failed')"
            ),
            {"e": engagement_id},
        )
        s.commit()
    migrate.upgrade(url=TEST_URL)
    with eng.connect() as conn:
        marked = dict(
            conn.execute(text("SELECT id, docker_daemon FROM runs WHERE id LIKE 'run\\_%'")).all()
        )
    # Running through the upgrade: on some daemon, and nothing says which. Not "nowhere".
    assert marked["run_live"] == "unrecorded" and marked["run_done"] is None
    column = {c["name"]: c for c in inspect(eng).get_columns("runs")}["docker_daemon"]
    assert column["nullable"] is True  # runs from before it, and runs that never reached Docker
    eng.dispose()


def test_0013_creates_the_artefact_table_an_upgraded_install_lacks():
    """An install at 0012 has no ``target_artefacts`` (0001's create_all ran before the model
    existed); 0013 must build the table the model describes, constraints included."""
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0012_target_credentials")  # a spec 028 install
    assert "target_artefacts" not in inspect(eng).get_table_names()

    migrate.upgrade(url=TEST_URL)

    inspector = inspect(eng)
    columns = {c["name"]: c for c in inspector.get_columns("target_artefacts")}
    assert set(columns) == {
        "id",
        "target_id",
        "engagement_id",
        "sha256",
        "bytes",
        "object_key",
        "stored_by_user_id",
        "created_at",
    }
    assert not any(c["nullable"] for c in columns.values())
    foreign = {fk["name"]: fk for fk in inspector.get_foreign_keys("target_artefacts")}
    pinned = foreign["fk_target_artefacts_target_engagement"]
    assert pinned["constrained_columns"] == ["target_id", "engagement_id"]
    assert pinned["referred_table"] == "targets"
    checks = {c["name"] for c in inspector.get_check_constraints("target_artefacts")}
    assert "ck_target_artefacts_bytes" in checks
    unique = {
        tuple(u["column_names"]) for u in inspector.get_unique_constraints("target_artefacts")
    }
    assert {("target_id",), ("object_key",)} <= unique
    eng.dispose()


# --- 0016: guardrail alerts (spec 048) -----------------------------------------------------------


def test_0016_allows_a_guardrail_alert_and_keeps_the_campaign_alerts():
    import datetime as dt

    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import Session

    from khandaq import migrate
    from khandaq import models as m

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0015_guardrail_runs")  # a spec 045 install
    columns = {c["name"]: c for c in inspect(eng).get_columns("alert_outbox")}
    assert "guardrail_run_id" not in columns
    assert columns["campaign_id"]["nullable"] is False and columns["diff_id"]["nullable"] is False

    with Session(eng) as s:
        user = m.User(email="mig-016@test")
        s.add(user)
        s.flush()
        engagement = m.Engagement(name="mig016", owner_user_id=user.id)
        s.add(engagement)
        s.flush()
        target = m.Target(
            engagement_id=engagement.id, type="agent", spec={"base_url": "https://g.invalid/check"}
        )
        s.add(target)
        s.flush()
        campaign = m.Campaign(
            engagement_id=engagement.id,
            name="weekly",
            adapter="echo",
            target_id=target.id,
            interval_minutes=60,
            next_run_at=dt.datetime.now(dt.UTC),
        )
        s.add(campaign)
        s.flush()
        # Inserted without the ORM: a spec 045 install has none of the columns added afterwards
        # (docker_daemon, adapter_image), which the model now names.
        run_id = s.execute(
            text(
                "INSERT INTO runs (id, engagement_id, adapter, state) "
                "VALUES ('run_mig016', :e, 'guardrail-replay', 'succeeded') RETURNING id"
            ),
            {"e": engagement.id},
        ).scalar_one()
        diff = m.CampaignDiff(campaign_id=campaign.id, run_id=run_id, baseline=False)
        s.add(diff)
        s.flush()
        row = m.GuardrailRun(
            run_id=run_id,
            engagement_id=engagement.id,
            target_id=target.id,
            corpus_sha256="sha256:" + "0" * 64,
            attacks_total=2,
            attacks_blocked=2,
            benign_total=1,
            benign_blocked=0,
            verdicts=[],
        )
        s.add(row)
        s.commit()
        ids = {
            "engagement_id": engagement.id,
            "campaign_id": campaign.id,
            "diff_id": diff.id,
            "run_id": run_id,
        }

    migrate.upgrade(url=TEST_URL)
    columns = {c["name"]: c for c in inspect(eng).get_columns("alert_outbox")}
    assert columns["guardrail_run_id"]["nullable"] is True
    assert columns["campaign_id"]["nullable"] is True and columns["diff_id"]["nullable"] is True
    checks = {c["name"] for c in inspect(eng).get_check_constraints("alert_outbox")}
    assert {"ck_alert_outbox_source", "ck_alert_outbox_campaign_pair"} <= checks
    uniques = {u["name"] for u in inspect(eng).get_unique_constraints("alert_outbox")}
    assert {"uq_alert_outbox_diff_channel", "uq_alert_outbox_guardrail_channel"} <= uniques

    guardrail_insert = text(
        "INSERT INTO alert_outbox (id, engagement_id, guardrail_run_id, channel, payload, "
        "next_attempt_at) VALUES (:id, :e, :r, :ch, '{}', now())"
    )
    campaign_insert = text(
        "INSERT INTO alert_outbox (id, engagement_id, campaign_id, diff_id, channel, payload, "
        "next_attempt_at) VALUES (:id, :e, :c, :d, 'webhook', '{}', now())"
    )
    with eng.begin() as conn:
        conn.execute(
            campaign_insert,
            {
                "id": "alr_camp",
                "e": ids["engagement_id"],
                "c": ids["campaign_id"],
                "d": ids["diff_id"],
            },
        )
        conn.execute(
            guardrail_insert,
            {"id": "alr_guard", "e": ids["engagement_id"], "r": ids["run_id"], "ch": "webhook"},
        )
    with pytest.raises(IntegrityError), eng.begin() as conn:  # one row per channel per replay
        conn.execute(
            guardrail_insert,
            {"id": "alr_guard2", "e": ids["engagement_id"], "r": ids["run_id"], "ch": "webhook"},
        )
    with pytest.raises(IntegrityError), eng.begin() as conn:  # not both sources in one row
        conn.execute(
            text(
                "INSERT INTO alert_outbox (id, engagement_id, campaign_id, diff_id, "
                "guardrail_run_id, channel, payload, next_attempt_at) "
                "VALUES ('alr_both', :e, :c, :d, :r, 'email', '{}', now())"
            ),
            {
                "e": ids["engagement_id"],
                "c": ids["campaign_id"],
                "d": ids["diff_id"],
                "r": ids["run_id"],
            },
        )
    with pytest.raises(IntegrityError), eng.begin() as conn:  # and never neither
        conn.execute(
            text(
                "INSERT INTO alert_outbox (id, engagement_id, channel, payload, next_attempt_at) "
                "VALUES ('alr_none', :e, 'webhook', '{}', now())"
            ),
            {"e": ids["engagement_id"]},
        )

    # History of a guardrail alert is not dropped by a downgrade.
    with pytest.raises(RuntimeError, match="guardrail alerts"):
        migrate.downgrade(url=TEST_URL, revision="0015_guardrail_runs")
    eng.dispose()


# --- 0017: incident traces (spec 049) -----------------------------------------------------------


def test_0017_creates_the_trace_tables_an_upgraded_install_lacks():
    """An install at 0016 has neither trace table (0001's create_all ran before the models
    existed); 0017 must build both the models describe, constraints included."""
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0016_guardrail_alert")  # a spec 048 install
    tables = set(inspect(eng).get_table_names())
    assert "trace_imports" not in tables and "incident_spans" not in tables

    migrate.upgrade(url=TEST_URL)

    inspector = inspect(eng)
    imports = {c["name"]: c for c in inspector.get_columns("trace_imports")}
    assert set(imports) == {
        "id",
        "engagement_id",
        "source",
        "payload_sha256",
        "payload_bytes",
        "spans_total",
        "spans_kept",
        "spans_stored",
        "spans_duplicate",
        "spans_skipped",
        "traces",
        "imported_by",
        "created_at",
    }
    assert not any(c["nullable"] for c in imports.values())
    spans = {c["name"]: c for c in inspector.get_columns("incident_spans")}
    assert set(spans) == {
        "id",
        "engagement_id",
        "import_id",
        "trace_id",
        "span_id",
        "parent_span_id",
        "name",
        "operation",
        "system",
        "model",
        "status",
        "started_at",
        "ended_at",
        "input_tokens",
        "output_tokens",
        "content_sha256",
        "created_at",
    }
    nullable = {name for name, column in spans.items() if column["nullable"]}
    assert nullable == {
        "parent_span_id",
        "operation",
        "system",
        "model",
        "input_tokens",
        "output_tokens",
    }
    checks = {c["name"] for c in inspector.get_check_constraints("trace_imports")}
    assert {
        "ck_trace_imports_source",
        "ck_trace_imports_payload_bytes",
        "ck_trace_imports_counts",
        "ck_trace_imports_counts_add_up",
    } <= checks
    span_checks = {c["name"] for c in inspector.get_check_constraints("incident_spans")}
    assert {
        "ck_incident_spans_status",
        "ck_incident_spans_time_order",
        "ck_incident_spans_tokens",
    } <= span_checks
    unique = {tuple(u["column_names"]) for u in inspector.get_unique_constraints("incident_spans")}
    assert ("engagement_id", "trace_id", "span_id") in unique

    # A span already stored is history the downgrade must not drop.
    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('mig_u', 'mig017@test')"))
        conn.execute(
            text(
                "INSERT INTO engagements (id, name, owner_user_id) "
                "VALUES ('mig_e', 'mig17', 'mig_u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO trace_imports (id, engagement_id, source, payload_sha256, "
                "payload_bytes, spans_total, spans_kept, spans_stored, spans_duplicate, "
                "spans_skipped, traces, imported_by) VALUES ('mig_i', 'mig_e', 'otel-genai', "
                "'sha256:0', 1, 1, 1, 1, 0, 0, 1, 'mig_u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO incident_spans (id, engagement_id, import_id, trace_id, span_id, "
                "name, status, started_at, ended_at, content_sha256) VALUES ('mig_s', 'mig_e', "
                "'mig_i', 't', 's', 'chat', 'ok', now(), now(), 'sha256:0')"
            )
        )
    with pytest.raises(RuntimeError, match="imported spans"):
        migrate.downgrade(url=TEST_URL, revision="0016_guardrail_alert")

    # The schema refuses a bad source, counts that do not add up, and one span twice.
    from sqlalchemy.exc import IntegrityError

    bad = (
        "INSERT INTO trace_imports (id, engagement_id, source, payload_sha256, payload_bytes, "
        "spans_total, spans_kept, spans_stored, spans_duplicate, spans_skipped, traces, "
        "imported_by) VALUES ('mig_x', 'mig_e', :source, 'sha256:0', 1, 1, 1, :stored, "
        ":duplicate, :skipped, 1, 'mig_u')"
    )
    with pytest.raises(IntegrityError), eng.begin() as conn:
        conn.execute(
            text(bad),
            {"source": "pirate", "stored": 1, "duplicate": 0, "skipped": 0},
        )
    with pytest.raises(IntegrityError), eng.begin() as conn:
        conn.execute(
            text(bad),
            {"source": "langfuse", "stored": 0, "duplicate": 0, "skipped": 0},
        )
    with pytest.raises(IntegrityError), eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incident_spans (id, engagement_id, import_id, trace_id, span_id, "
                "name, status, started_at, ended_at, content_sha256) VALUES ('mig_s2', 'mig_e', "
                "'mig_i', 't', 's', 'chat', 'ok', now(), now(), 'sha256:0')"
            )
        )

    # An import record alone (an accepted export with no kept span) is history too.
    with eng.begin() as conn:
        conn.execute(text("DELETE FROM incident_spans"))
    with pytest.raises(RuntimeError, match="import records"):
        migrate.downgrade(url=TEST_URL, revision="0016_guardrail_alert")
    eng.dispose()


# --- 0018: incident detections (spec 053) -------------------------------------------------------


def test_0018_creates_the_detection_table_an_upgraded_install_lacks():
    """An install at 0017 has no incident_detections table (0001's create_all ran before the
    model existed); 0018 must build it with its keys, checks and the refusal to downgrade."""
    from sqlalchemy.exc import IntegrityError

    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0017_incident_traces")  # a spec 049 install
    assert "incident_detections" not in set(inspect(eng).get_table_names())

    migrate.upgrade(url=TEST_URL)

    inspector = inspect(eng)
    cols = {c["name"]: c for c in inspector.get_columns("incident_detections")}
    assert set(cols) == {
        "id",
        "engagement_id",
        "finding_id",
        "trace_id",
        "span_id",
        "note",
        "detected_by",
        "created_at",
    }
    assert {name for name, column in cols.items() if column["nullable"]} == {"note"}
    unique = {
        tuple(u["column_names"]) for u in inspector.get_unique_constraints("incident_detections")
    }
    assert ("engagement_id", "finding_id", "trace_id", "span_id") in unique
    checks = {c["name"] for c in inspector.get_check_constraints("incident_detections")}
    assert "ck_incident_detections_note" in checks
    fks = {fk["name"] for fk in inspector.get_foreign_keys("incident_detections")}
    assert {"fk_incident_detections_finding", "fk_incident_detections_span"} <= fks

    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('mig_d18u', 'mig018@test')"))
        conn.execute(
            text(
                "INSERT INTO engagements (id, name, owner_user_id) "
                "VALUES ('mig_d18e', 'mig18', 'mig_d18u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO engagements (id, name, owner_user_id) "
                "VALUES ('mig_d18x', 'mig18x', 'mig_d18u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO runs (id, engagement_id, adapter, state) "
                "VALUES ('mig_d18r', 'mig_d18e', 'echo', 'succeeded')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO runs (id, engagement_id, adapter, state) "
                "VALUES ('mig_d18rx', 'mig_d18x', 'echo', 'succeeded')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO findings (id, engagement_id, run_id, fingerprint, severity, body) "
                "VALUES ('mig_d18f', 'mig_d18e', 'mig_d18r', 'sha256:a', 'high', '{}')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO findings (id, engagement_id, run_id, fingerprint, severity, body) "
                "VALUES ('mig_d18fx', 'mig_d18x', 'mig_d18rx', 'sha256:b', 'high', '{}')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO trace_imports (id, engagement_id, source, payload_sha256, "
                "payload_bytes, spans_total, spans_kept, spans_stored, spans_duplicate, "
                "spans_skipped, traces, imported_by) VALUES ('mig_d18i', 'mig_d18e', 'otel-genai', "
                "'sha256:0', 1, 1, 1, 1, 0, 0, 1, 'mig_d18u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO trace_imports (id, engagement_id, source, payload_sha256, "
                "payload_bytes, spans_total, spans_kept, spans_stored, spans_duplicate, "
                "spans_skipped, traces, imported_by) VALUES ('mig_d18ix', 'mig_d18x', "
                "'otel-genai', 'sha256:0', 1, 1, 1, 1, 0, 0, 1, 'mig_d18u')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO incident_spans (id, engagement_id, import_id, trace_id, span_id, "
                "name, status, started_at, ended_at, content_sha256) VALUES ('mig_d18s', "
                "'mig_d18e', 'mig_d18i', 't', 's', 'chat', 'ok', now(), now(), 'sha256:0')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO incident_spans (id, engagement_id, import_id, trace_id, span_id, "
                "name, status, started_at, ended_at, content_sha256) VALUES ('mig_d18sx', "
                "'mig_d18x', 'mig_d18ix', 't', 'sx', 'chat', 'ok', now(), now(), 'sha256:0')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO incident_detections (id, engagement_id, finding_id, trace_id, "
                "span_id, detected_by) VALUES ('mig_d18d', 'mig_d18e', 'mig_d18f', 't', 's', "
                "'mig_d18u')"
            )
        )

    # A recorded detection is history the downgrade must not drop.
    with pytest.raises(RuntimeError, match="recorded detections"):
        migrate.downgrade(url=TEST_URL, revision="0017_incident_traces")

    # The schema refuses a link twice, a link across engagements, and a blank or over-long note.
    def insert(conn, det_id: str, engagement: str, finding: str, trace: str, span: str, note=None):
        conn.execute(
            text(
                "INSERT INTO incident_detections (id, engagement_id, finding_id, trace_id, "
                "span_id, detected_by, note) VALUES (:det, :e, :f, :t, :s, 'mig_d18u', :note)"
            ),
            {
                "det": det_id,
                "e": engagement,
                "f": finding,
                "t": trace,
                "s": span,
                "note": note,
            },
        )

    with pytest.raises(IntegrityError), eng.begin() as conn:
        insert(conn, "mig_d18dup", "mig_d18e", "mig_d18f", "t", "s")
    with pytest.raises(IntegrityError), eng.begin() as conn:
        insert(conn, "mig_d18crossf", "mig_d18e", "mig_d18fx", "t", "s")
    with pytest.raises(IntegrityError), eng.begin() as conn:
        insert(conn, "mig_d18crosss", "mig_d18e", "mig_d18f", "t", "sx")

    # Two more spans of the engagement for the note checks (one link per finding and span).
    with eng.begin() as conn:
        for suffix in ("2", "3"):
            conn.execute(
                text(
                    "INSERT INTO incident_spans (id, engagement_id, import_id, trace_id, span_id, "
                    "name, status, started_at, ended_at, content_sha256) VALUES (:sid, "
                    "'mig_d18e', 'mig_d18i', 't', :span, 'chat', 'ok', now(), now(), 'sha256:0')"
                ),
                {"sid": "mig_d18s" + suffix, "span": "s" + suffix},
            )
    with pytest.raises(IntegrityError), eng.begin() as conn:
        insert(conn, "mig_d18blank", "mig_d18e", "mig_d18f", "t", "s2", "   ")
    with pytest.raises(IntegrityError), eng.begin() as conn:
        insert(conn, "mig_d18long", "mig_d18e", "mig_d18f", "t", "s3", "x" * 2001)

    # Once the detections are gone the downgrade drops the table.
    with eng.begin() as conn:
        conn.execute(text("DELETE FROM incident_detections"))
    migrate.downgrade(url=TEST_URL, revision="0017_incident_traces")
    assert "incident_detections" not in set(inspect(eng).get_table_names())
    migrate.upgrade(url=TEST_URL)
    eng.dispose()


# --- 0019: API tokens expire (spec 055) ---------------------------------------------------------


def test_0019_gives_existing_tokens_an_expiry():
    """An install at 0018 has api_tokens rows without expires_at (0001's create_all ran before
    the column existed); 0019 adds it, fills each row with created_at + 90 days, makes it NOT
    NULL, and the downgrade drops the column again."""
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0018_incident_detections")  # a spec 053 install
    assert "expires_at" not in {c["name"] for c in inspect(eng).get_columns("api_tokens")}

    with eng.begin() as conn:
        conn.execute(text("INSERT INTO users (id, email) VALUES ('mig_d19u', 'mig019@test')"))
        conn.execute(
            text(
                "INSERT INTO api_tokens (id, user_id, name, hash, created_at) VALUES "
                "('mig_d19old', 'mig_d19u', 'old', 'h1', now() - interval '120 days'), "
                "('mig_d19new', 'mig_d19u', 'new', 'h2', now() - interval '10 days')"
            )
        )

    migrate.upgrade(url=TEST_URL)

    cols = {c["name"]: c for c in inspect(eng).get_columns("api_tokens")}
    assert cols["expires_at"]["nullable"] is False
    # The 90 days are added the way the spec words them (created_at + 90 days, SQL semantics; a
    # DST change in between makes the absolute difference 90 days ± 1 hour, as it should).
    with eng.begin() as conn:
        rows = {
            row[0]: (row[1], row[2])
            for row in conn.execute(
                text(
                    "SELECT id, (expires_at = created_at + interval '90 days')::int AS matches, "
                    "(expires_at < now())::int AS past FROM api_tokens WHERE user_id = 'mig_d19u'"
                )
            ).all()
        }
    assert set(rows) == {"mig_d19old", "mig_d19new"}
    assert all(matches == 1 for matches, _ in rows.values())  # every row is created_at + 90 days
    assert rows["mig_d19old"] == (1, 1)  # 120 days old: already expired
    assert rows["mig_d19new"] == (1, 0)  # 10 days old: 80 days left

    migrate.downgrade(url=TEST_URL, revision="0018_incident_detections")
    assert "expires_at" not in {c["name"] for c in inspect(eng).get_columns("api_tokens")}
    migrate.upgrade(url=TEST_URL)
    eng.dispose()


# --- 0020: a run's adapter image (spec 058) -----------------------------------------------------


def test_0020_adds_the_adapter_image_column_an_upgraded_install_lacks():
    """An install at 0019 has runs without adapter_image; 0020 adds the nullable column and its
    downgrade drops it again."""
    from khandaq import migrate

    eng = create_engine(TEST_URL, future=True)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate.upgrade(url=TEST_URL)
    migrate.downgrade(url=TEST_URL, revision="0019_api_token_expiry")
    assert "adapter_image" not in {c["name"] for c in inspect(eng).get_columns("runs")}

    migrate.upgrade(url=TEST_URL)
    columns = {c["name"]: c for c in inspect(eng).get_columns("runs")}
    assert columns["adapter_image"]["nullable"] is True

    migrate.downgrade(url=TEST_URL, revision="0019_api_token_expiry")
    assert "adapter_image" not in {c["name"] for c in inspect(eng).get_columns("runs")}
    migrate.upgrade(url=TEST_URL)
    eng.dispose()
