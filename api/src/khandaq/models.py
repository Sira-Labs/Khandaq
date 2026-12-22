"""SQLAlchemy models — the Khandaq persistence schema (spec 001).

These tables are the durable home for engagements, scope, runs, findings, evidence and the audit
log. The integrity constraints here are load-bearing for the authorised-use guarantees:

- ``findings.dedup_of`` is a **composite** foreign key, so a duplicate can only ever point at a
  finding in the *same* engagement (no cross-engagement linkage).
- ``ledger_entries`` is unique and ordered per engagement (the hash chain, ADR-0007).
- ``audit_log`` is made append-only by a database trigger in the migration (see migrations/).

Enumerations are expressed as ``CHECK`` constraints rather than native PG enum types, so migrations
stay simple and values are still enforced in the database.
"""

from __future__ import annotations

import datetime as dt
import secrets

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def new_id(prefix: str) -> str:
    """A short, URL-safe, prefixed identifier, e.g. ``eng_1a2b3c4d5e6f7081``."""
    return f"{prefix}_{secrets.token_hex(8)}"


class Base(DeclarativeBase):
    pass


def _created_at() -> Mapped[dt.datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class User(Base):
    __tablename__ = "users"
    # `auth_token_id` below is a transient, non-column attribute (allowed by this flag).
    __allow_unmapped__ = True
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("usr"))
    email: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    # The identity-provider account (OIDC `iss` + `sub`) this user signs in as — the stable key.
    # Email is for display and the allow-list; NULL until a pre-0006 user's next sign-in links it,
    # and for dev-stub users. Migration 0006.
    oidc_issuer: Mapped[str | None] = mapped_column(Text)
    oidc_subject: Mapped[str | None] = mapped_column(Text)
    display_name: Mapped[str | None] = mapped_column(Text)
    org_role: Mapped[str] = mapped_column(Text, nullable=False, server_default="member")
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("org_role in ('admin','member','read_only')", name="ck_users_org_role"),
        CheckConstraint(
            "(oidc_issuer IS NULL) = (oidc_subject IS NULL)", name="ck_users_oidc_identity_pair"
        ),
        Index("uq_users_oidc_identity", "oidc_issuer", "oidc_subject", unique=True),
    )

    # Set by deps.current_user when an API token authenticated this request, so audit.record can
    # attribute the action to the token (spec 008). Not a column: each request has its own DB
    # session, hence its own User instance, so the value never leaks across requests.
    auth_token_id: str | None = None


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("tok"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    hash: Mapped[str] = mapped_column(Text, nullable=False)
    last_used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    # When the token stops working (spec 055); at or after it the token is refused like a revoked
    # one. Set once at creation, never extended.
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()


class UserSession(Base):
    """A server-side login session (BFF; ADR-0005 / spec 008).

    The browser holds only the ``__Host-khandaq_session`` cookie carrying this row's id — never an
    OIDC token. ``csrf`` is the double-submit token checked on state-changing requests.
    """

    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("ses"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    csrf: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[dt.datetime] = _created_at()


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("eng"))
    name: Mapped[str] = mapped_column(Text, nullable=False)
    client: Mapped[str | None] = mapped_column(Text)
    owner_user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default="draft")
    authorisation_ref: Mapped[str | None] = mapped_column(Text)
    activated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("state in ('draft','active','closed')", name="ck_engagements_state"),
    )


class EngagementMember(Base):
    __tablename__ = "engagement_members"
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("role in ('owner','operator','analyst','viewer')", name="ck_members_role"),
    )


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("tgt"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    type: Mapped[str] = mapped_column(Text, nullable=False)
    spec: Mapped[dict] = mapped_column(JSONB, nullable=False)
    credential_ref: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint(
            "type in ('llm_endpoint','agent','mcp_server','model_artifact','dataset')",
            name="ck_targets_type",
        ),
        # Lets a credential's composite foreign key pin it to its target's own engagement.
        UniqueConstraint("id", "engagement_id", name="uq_targets_id_engagement"),
    )


class TargetCredential(Base):
    """One write-only secret per target (spec 028, ADR-0006): an ADR-0016 envelope, never
    plaintext. Deleted outright when cleared or when its engagement closes."""

    __tablename__ = "target_credentials"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("tcr"))
    target_id: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    engagement_id: Mapped[str] = mapped_column(Text, nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[dt.datetime] = _created_at()
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    set_by_user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(
            ["target_id", "engagement_id"],
            ["targets.id", "targets.engagement_id"],
            name="fk_target_credentials_target_engagement",
        ),
        CheckConstraint("version >= 1", name="ck_target_credentials_version"),
    )


class TargetArtefact(Base):
    """The stored content of a model or dataset target (spec 034): its digest, size and object key.
    The bytes are an ADR-0016 envelope in the evidence store, never in the database."""

    __tablename__ = "target_artefacts"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("tar"))
    target_id: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    engagement_id: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    object_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    stored_by_user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        ForeignKeyConstraint(
            ["target_id", "engagement_id"],
            ["targets.id", "targets.engagement_id"],
            name="fk_target_artefacts_target_engagement",
        ),
        CheckConstraint("bytes > 0", name="ck_target_artefacts_bytes"),
        Index("ix_target_artefacts_engagement", "engagement_id"),
    )


class Scope(Base):
    __tablename__ = "scopes"
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    allow: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    deny: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    roe: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    locked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[dt.datetime] = _created_at()


class Suite(Base):
    __tablename__ = "suites"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("ste"))
    name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    definition: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("run"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    suite_id: Mapped[str | None] = mapped_column(ForeignKey("suites.id"))
    adapter: Mapped[str] = mapped_column(Text, nullable=False)
    adapter_version: Mapped[str | None] = mapped_column(Text)
    target_id: Mapped[str | None] = mapped_column(ForeignKey("targets.id"))
    params: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default="queued")
    reject_reason: Mapped[str | None] = mapped_column(Text)
    # The Docker daemon a container run's objects are on (spec 032); set before any is created.
    docker_daemon: Mapped[str | None] = mapped_column(Text)
    # The image reference the run was started from (spec 058): the tag reference, or
    # `repo@sha256:<digest>` when the image is pinned.
    adapter_image: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[dt.datetime] = _created_at()
    # The campaign that scheduled this run, if any (spec 016). Migration 0008.
    campaign_id: Mapped[str | None] = mapped_column(ForeignKey("campaigns.id"))
    __table_args__ = (
        CheckConstraint(
            "state in ('queued','running','succeeded','failed','rejected')",
            name="ck_runs_state",
        ),
        Index("ix_runs_campaign_created", "campaign_id", "created_at"),
    )


class Campaign(Base):
    """A run template re-run every ``interval_minutes`` by the worker (spec 016, ADR-0017)."""

    __tablename__ = "campaigns"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("cmp"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    adapter: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False)
    params: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    next_run_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[dt.datetime] = _created_at()
    updated_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("interval_minutes > 0", name="ck_campaigns_interval"),
        Index("ix_campaigns_due", "enabled", "next_run_at"),
    )


class CampaignDiff(Base):
    """What a successful campaign run changed against the campaign's earlier runs (spec 016).
    Append-only (trigger, migration 0008)."""

    __tablename__ = "campaign_diffs"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("dif"))
    campaign_id: Mapped[str] = mapped_column(ForeignKey("campaigns.id"), nullable=False)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False, unique=True)
    previous_run_id: Mapped[str | None] = mapped_column(ForeignKey("runs.id"))
    baseline: Mapped[bool] = mapped_column(Boolean, nullable=False)
    new: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    regressed: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    resolved: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    unchanged_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    worsened: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (Index("ix_campaign_diffs_campaign_created", "campaign_id", "created_at"),)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("fnd"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    canonical: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    dedup_of: Mapped[str | None] = mapped_column(Text)
    rule_id: Mapped[str | None] = mapped_column(Text)
    title: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default="firm")
    body: Mapped[dict] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="open")
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        # Target for the composite self-FK below.
        UniqueConstraint("engagement_id", "id", name="uq_findings_engagement_id"),
        # One canonical finding per fingerprint per engagement (cross-run dedup, ADR-0003);
        # later sightings are non-canonical rows linked via dedup_of. Migration 0003.
        Index(
            "uq_findings_canonical_fingerprint",
            "engagement_id",
            "fingerprint",
            unique=True,
            postgresql_where=text("canonical"),
        ),
        # A duplicate may only reference a finding in the SAME engagement.
        ForeignKeyConstraint(
            ["engagement_id", "dedup_of"],
            ["findings.engagement_id", "findings.id"],
            name="fk_findings_dedup_same_engagement",
        ),
        CheckConstraint(
            "severity in ('info','low','medium','high','critical')", name="ck_findings_severity"
        ),
        CheckConstraint(
            "confidence in ('tentative','firm','confirmed')", name="ck_findings_confidence"
        ),
        CheckConstraint(
            "status in ('open','triaged','accepted_risk','fixed','false_positive')",
            name="ck_findings_status",
        ),
    )


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("ev"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    object_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    created_at: Mapped[dt.datetime] = _created_at()


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("led"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), nullable=False)
    entry_hash: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str | None] = mapped_column(Text)
    # Entry format (ADR-0014): 1 seals the artefact's sha256 alone; 2 seals the evidence row's
    # metadata too. Rows written before migration 0005 are 1; new rows take the core's format.
    format: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default="2")
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (UniqueConstraint("engagement_id", "seq", name="uq_ledger_engagement_seq"),)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("aud"))
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    actor_token_id: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    engagement_id: Mapped[str | None] = mapped_column(ForeignKey("engagements.id"))
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    __table_args__ = (
        # Per-engagement action lookups, e.g. "did this instance export this report pin?" (spec
        # 013). Migration 0007.
        Index("ix_audit_log_engagement_action", "engagement_id", "action"),
    )


class AlertOutbox(Base):
    """An alert waiting for (or done with) delivery (specs 017, 048). Queued in the transaction
    that records its worsened campaign diff or guardrail replay, so a worker crash cannot lose it.
    A row is either a campaign alert (``campaign_id`` and ``diff_id``) or a guardrail alert
    (``guardrail_run_id``), never both."""

    __tablename__ = "alert_outbox"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("alr"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    campaign_id: Mapped[str | None] = mapped_column(ForeignKey("campaigns.id"))
    diff_id: Mapped[str | None] = mapped_column(ForeignKey("campaign_diffs.id"))
    guardrail_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("guardrail_runs.run_id", name="fk_alert_outbox_guardrail_run")
    )
    # One row per channel per diff or guardrail run (specs 022, 048): each is retried and
    # audited on its own.
    channel: Mapped[str] = mapped_column(Text, nullable=False, server_default="webhook")
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, server_default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    next_attempt_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[dt.datetime] = _created_at()
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint("state in ('pending','sent','failed')", name="ck_alert_outbox_state"),
        CheckConstraint("channel in ('webhook','email')", name="ck_alert_outbox_channel"),
        CheckConstraint(
            "(diff_id IS NOT NULL)::int + (guardrail_run_id IS NOT NULL)::int = 1",
            name="ck_alert_outbox_source",
        ),
        CheckConstraint(
            "(diff_id IS NULL) = (campaign_id IS NULL)", name="ck_alert_outbox_campaign_pair"
        ),
        UniqueConstraint("diff_id", "channel", name="uq_alert_outbox_diff_channel"),
        UniqueConstraint("guardrail_run_id", "channel", name="uq_alert_outbox_guardrail_channel"),
        Index("ix_alert_outbox_due", "state", "next_attempt_at"),
    )


class WorkerHeartbeat(Base):
    """A worker's last sign of life and its settings summary (spec 023). Operational telemetry:
    no engagement state, so not audited; rows not seen for a week are pruned."""

    __tablename__ = "worker_heartbeats"
    id: Mapped[str] = mapped_column(Text, primary_key=True)  # <hostname>:<pid>
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    app_version: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[dict] = mapped_column(JSONB, nullable=False)
    __table_args__ = (Index("ix_worker_heartbeats_seen", "seen_at"),)


class GuardrailRun(Base):
    """One succeeded guardrail-replay run's measurement (spec 045): its corpus, the validated
    per-prompt verdicts and the counts the rates are derived from. Written in the run's own
    transaction; the prompt text stays in ``runs.params`` and is never copied here."""

    __tablename__ = "guardrail_runs"
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), primary_key=True)
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False)
    corpus_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    attacks_total: Mapped[int] = mapped_column(Integer, nullable=False)
    attacks_blocked: Mapped[int] = mapped_column(Integer, nullable=False)
    benign_total: Mapped[int] = mapped_column(Integer, nullable=False)
    benign_blocked: Mapped[int] = mapped_column(Integer, nullable=False)
    # [{index, prompt_sha256, label, blocked}], validated against the corpus in run.params.
    verdicts: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("attacks_total > 0", name="ck_guardrail_runs_attacks_total"),
        CheckConstraint("benign_total > 0", name="ck_guardrail_runs_benign_total"),
        CheckConstraint(
            "attacks_blocked >= 0 AND attacks_blocked <= attacks_total",
            name="ck_guardrail_runs_attacks_blocked",
        ),
        CheckConstraint(
            "benign_blocked >= 0 AND benign_blocked <= benign_total",
            name="ck_guardrail_runs_benign_blocked",
        ),
        Index("ix_guardrail_runs_target_created", "target_id", "created_at"),
    )


class TraceImport(Base):
    """One accepted import of runtime telemetry into an engagement (spec 049): the source, the
    digest of the export as received and what became of its spans. Text of the traces is never
    here; ``incident_spans`` holds the documented scalars and a digest."""

    __tablename__ = "trace_imports"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("imp"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    payload_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    spans_total: Mapped[int] = mapped_column(Integer, nullable=False)
    spans_kept: Mapped[int] = mapped_column(Integer, nullable=False)
    spans_stored: Mapped[int] = mapped_column(Integer, nullable=False)
    spans_duplicate: Mapped[int] = mapped_column(Integer, nullable=False)
    spans_skipped: Mapped[int] = mapped_column(Integer, nullable=False)
    traces: Mapped[int] = mapped_column(Integer, nullable=False)
    imported_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("source in ('otel-genai','langfuse')", name="ck_trace_imports_source"),
        CheckConstraint("payload_bytes > 0", name="ck_trace_imports_payload_bytes"),
        CheckConstraint(
            "spans_total >= 0 AND spans_kept >= 0 AND spans_stored >= 0 "
            "AND spans_duplicate >= 0 AND spans_skipped >= 0 AND traces >= 0",
            name="ck_trace_imports_counts",
        ),
        CheckConstraint(
            "spans_stored + spans_duplicate = spans_kept "
            "AND spans_kept + spans_skipped = spans_total",
            name="ck_trace_imports_counts_add_up",
        ),
        Index("ix_trace_imports_engagement_created", "engagement_id", "created_at"),
    )


class IncidentSpan(Base):
    """One kept span of an imported trace (spec 049): identifiers, timing, the documented
    ``gen_ai.*`` scalars, token counts and a digest of what the span carried. Never the prompt
    or the completion."""

    __tablename__ = "incident_spans"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("isp"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    import_id: Mapped[str] = mapped_column(ForeignKey("trace_imports.id"), nullable=False)
    trace_id: Mapped[str] = mapped_column(Text, nullable=False)
    span_id: Mapped[str] = mapped_column(Text, nullable=False)
    parent_span_id: Mapped[str | None] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    operation: Mapped[str | None] = mapped_column(Text)
    system: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="unset")
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    content_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        CheckConstraint("status in ('unset','ok','error')", name="ck_incident_spans_status"),
        CheckConstraint("ended_at >= started_at", name="ck_incident_spans_time_order"),
        CheckConstraint(
            "(input_tokens IS NULL OR input_tokens >= 0) "
            "AND (output_tokens IS NULL OR output_tokens >= 0)",
            name="ck_incident_spans_tokens",
        ),
        UniqueConstraint(
            "engagement_id", "trace_id", "span_id", name="uq_incident_spans_trace_span"
        ),
        Index("ix_incident_spans_engagement_started", "engagement_id", "started_at"),
    )


class IncidentDetection(Base):
    """A recorded detection (spec 053): one canonical finding linked to one span of the
    engagement's imported traces by a member. An analyst's record, never prompt text."""

    __tablename__ = "incident_detections"
    id: Mapped[str] = mapped_column(Text, primary_key=True, default=lambda: new_id("det"))
    engagement_id: Mapped[str] = mapped_column(ForeignKey("engagements.id"), nullable=False)
    finding_id: Mapped[str] = mapped_column(Text, nullable=False)
    trace_id: Mapped[str] = mapped_column(Text, nullable=False)
    span_id: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    detected_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[dt.datetime] = _created_at()
    __table_args__ = (
        # Both ends live in the same engagement as the detection (composite keys of 0003/0017).
        ForeignKeyConstraint(
            ["engagement_id", "finding_id"],
            ["findings.engagement_id", "findings.id"],
            name="fk_incident_detections_finding",
        ),
        ForeignKeyConstraint(
            ["engagement_id", "trace_id", "span_id"],
            ["incident_spans.engagement_id", "incident_spans.trace_id", "incident_spans.span_id"],
            name="fk_incident_detections_span",
        ),
        UniqueConstraint(
            "engagement_id",
            "finding_id",
            "trace_id",
            "span_id",
            name="uq_incident_detections_link",
        ),
        CheckConstraint(
            "note IS NULL OR (char_length(note) BETWEEN 1 AND 2000 AND btrim(note) <> '')",
            name="ck_incident_detections_note",
        ),
        Index("ix_incident_detections_engagement_created", "engagement_id", "created_at"),
    )
