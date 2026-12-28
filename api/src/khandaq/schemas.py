"""Pydantic request/response models for the engagement API (spec 002)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

TargetType = Literal["llm_endpoint", "agent", "mcp_server", "model_artifact", "dataset"]


class EngagementCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    client: str | None = None


class EngagementOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    client: str | None
    owner_user_id: str
    state: str
    authorisation_ref: str | None
    created_at: dt.datetime
    activated_at: dt.datetime | None
    closed_at: dt.datetime | None


class TargetCreate(BaseModel):
    type: TargetType
    spec: dict[str, Any]


class TargetOut(BaseModel):
    id: str
    engagement_id: str
    type: str
    spec: dict[str, Any]
    # Whether a write-only credential is stored (spec 028). The value itself is never returned.
    has_credential: bool = False
    credential_updated_at: dt.datetime | None = None
    # Whether the target's content is stored (spec 034), and its size. Never the content.
    has_artefact: bool = False
    artefact_bytes: int | None = None


class ArtefactOut(BaseModel):
    """The stored content of a model or dataset target (spec 034): what it is, never the bytes."""

    target_id: str
    sha256: str
    bytes: int
    stored_at: dt.datetime


class CredentialOut(BaseModel):
    has_credential: bool
    version: int
    updated_at: dt.datetime


class ScopeIn(BaseModel):
    allow: dict[str, Any] = Field(default_factory=dict)
    deny: list[dict[str, Any]] = Field(default_factory=list)
    roe: dict[str, Any] = Field(default_factory=dict)


class ScopeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    engagement_id: str
    version: int
    allow: dict[str, Any]
    deny: list[dict[str, Any]]
    roe: dict[str, Any]
    locked: bool


class ActivateIn(BaseModel):
    authorisation_ref: str = Field(min_length=1)


class ScopeCheckIn(BaseModel):
    target_id: str
    params: dict[str, Any] = Field(default_factory=dict)
    # With an adapter, the pre-flight also checks it can honour the rules of engagement (spec 027).
    adapter: str | None = None


class ScopeCheckOut(BaseModel):
    allowed: bool
    reason: str | None = None


class MemberOut(BaseModel):
    user_id: str
    role: str
    email: str | None = None


class MemberAdd(BaseModel):
    """A member to add (spec 062). Only the types are checked here; what the strings may hold
    is checked by the members service, whose refusals carry a fixed message."""

    email: str
    role: str


class MemberRole(BaseModel):
    """The role to give a member (spec 062)."""

    role: str


class AdapterOut(BaseModel):
    name: str
    version: str
    phases: list[str]
    frameworks: list[str]
    builtin: bool
    paces_requests: bool
    forwarder_paced: bool
    accepts_credential: bool
    # Spec 038: an offline adapter reaches no network and is handed these stored contents.
    offline: bool
    inputs: list[str]


class RunCreate(BaseModel):
    adapter: str
    target_id: str
    params: dict[str, Any] = Field(default_factory=dict)


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    adapter: str
    adapter_version: str | None
    target_id: str | None
    state: str
    reject_reason: str | None
    started_at: dt.datetime | None
    ended_at: dt.datetime | None
    created_at: dt.datetime
    campaign_id: str | None = None


class FindingOut(BaseModel):
    id: str
    fingerprint: str
    rule_id: str
    title: str | None
    severity: str
    confidence: str
    status: str
    phase: str | None = None
    mappings: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    also_found_by: list[str] = Field(default_factory=list)


class FindingTriage(BaseModel):
    """A triage decision: the status an analyst gives a finding, and why (spec 060).

    Only the types are checked here. What the strings may hold is checked by the triage
    service, whose refusals carry a fixed message: a validation error of this model would echo
    the rejected text, and text with an unpaired surrogate cannot be encoded into a response."""

    status: str
    note: str | None = None


class ScannerRunOut(BaseModel):
    """A scanner and its latest succeeded run on the target, if it has one (spec 041)."""

    model_config = ConfigDict(from_attributes=True)
    adapter: str
    run_id: str | None
    adapter_version: str | None
    ended_at: dt.datetime | None


class ConsensusSubjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    member: str
    name: str
    reported_by: dict[str, dict[str, str]]
    agreement: str  # all | only | unconfirmed


class ScannerConsensusOut(BaseModel):
    """What both model scanners report about a target, and what only one does (spec 041)."""

    model_config = ConfigDict(from_attributes=True)
    target_id: str
    scanners: list[ScannerRunOut]
    complete: bool
    subjects: list[ConsensusSubjectOut]
    not_comparable: list[dict[str, str | None]]
    summary: dict[str, Any]


class GuardrailDriftOut(BaseModel):
    """What changed against the previous run of the same corpus (spec 045)."""

    model_config = ConfigDict(from_attributes=True)
    previous_run_id: str
    attack_block_rate_delta: float
    false_positive_rate_delta: float
    regressed: list[int]
    improved: list[int]
    new_false_positives: list[int]
    resolved_false_positives: list[int]
    worsened: bool


class GuardrailRunOut(BaseModel):
    """One guardrail-replay run's rates and its drift against the previous run of its corpus."""

    model_config = ConfigDict(from_attributes=True)
    run_id: str
    adapter_version: str | None
    ended_at: dt.datetime | None
    corpus_sha256: str
    attacks_total: int
    attacks_blocked: int
    attack_block_rate: float
    benign_total: int
    benign_blocked: int
    false_positive_rate: float
    baseline: bool
    drift: GuardrailDriftOut | None


class GuardrailOut(BaseModel):
    """The guardrail-regression harness view of an agent target: its runs, newest first."""

    target_id: str
    runs: list[GuardrailRunOut]


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    actor_user_id: str | None
    actor_token_id: str | None
    action: str
    engagement_id: str | None
    detail: dict[str, Any]
    at: dt.datetime


class ReportPin(BaseModel):
    """The ``evidence`` pin of an exported report, posted back for re-verification (spec 013).

    Extra keys (the report's ``verify`` block) are ignored, so the block can be posted as is. The
    count is a strict integer: ``"3"`` or ``3.0`` is a malformed pin, not a coercible one."""

    model_config = ConfigDict(extra="ignore")
    root: str | None = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    count: int = Field(strict=True, ge=0, le=2**63 - 1)

    @model_validator(mode="after")
    def _root_iff_entries(self) -> ReportPin:
        if (self.root is None) != (self.count == 0):
            raise ValueError("root is null exactly when count is 0")
        return self


class CampaignCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    adapter: str = Field(min_length=1, max_length=100)
    target_id: str
    params: dict[str, Any] = Field(default_factory=dict)
    interval_minutes: int = Field(strict=True, gt=0, le=60 * 24 * 366)
    start_at: dt.datetime | None = None


class CampaignUpdate(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, strict=True, gt=0, le=60 * 24 * 366)


class CampaignOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    name: str
    adapter: str
    target_id: str
    params: dict[str, Any]
    interval_minutes: int
    enabled: bool
    next_run_at: dt.datetime
    created_by: str | None
    created_at: dt.datetime
    updated_at: dt.datetime


class DiffEntry(BaseModel):
    fingerprint: str
    finding_id: str
    rule_id: str
    severity: str
    title: str | None = None


class DiffOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    campaign_id: str
    run_id: str
    previous_run_id: str | None
    baseline: bool
    new: list[DiffEntry]
    regressed: list[DiffEntry]
    resolved: list[DiffEntry]
    unchanged_count: int
    findings_count: int
    worsened: bool
    created_at: dt.datetime


class TraceImportOut(BaseModel):
    """What one accepted import of a trace export stored (spec 049)."""

    model_config = ConfigDict(from_attributes=True)
    import_id: str
    source: str
    payload_sha256: str
    payload_bytes: int
    spans_total: int
    spans_kept: int
    spans_stored: int
    spans_duplicate: int
    spans_skipped: int
    traces: int
    imported_at: dt.datetime


class TraceSummaryOut(BaseModel):
    """One imported trace: its span count, time span, models and error count (spec 049)."""

    model_config = ConfigDict(from_attributes=True)
    trace_id: str
    spans: int
    first_started_at: dt.datetime
    last_ended_at: dt.datetime
    models: list[str]
    error_spans: int
    input_tokens: int | None
    output_tokens: int | None


class SpanOut(BaseModel):
    """One stored span of an imported trace: scalars and a digest, never the text (spec 049)."""

    model_config = ConfigDict(from_attributes=True)
    span_id: str
    parent_span_id: str | None
    trace_id: str
    name: str
    operation: str | None
    system: str | None
    model: str | None
    status: str
    started_at: dt.datetime
    ended_at: dt.datetime
    duration_ms: float
    input_tokens: int | None
    output_tokens: int | None
    content_sha256: str
    import_id: str


class TraceOut(BaseModel):
    trace_id: str
    spans: list[SpanOut]


class TimelineEntryOut(BaseModel):
    """One entry of the incident timeline: a finding or an imported span (spec 049)."""

    model_config = ConfigDict(from_attributes=True)
    kind: Literal["finding", "span"]
    at: dt.datetime
    finding_id: str | None = None
    run_id: str | None = None
    rule_id: str | None = None
    title: str | None = None
    severity: str | None = None
    status: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    name: str | None = None
    operation: str | None = None
    model: str | None = None
    span_status: str | None = None
    duration_ms: float | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


class TimelineOut(BaseModel):
    engagement_id: str
    since: dt.datetime | None = Field(default=None, serialization_alias="from")
    until: dt.datetime | None = Field(default=None, serialization_alias="to")
    truncated: bool
    entries: list[TimelineEntryOut]


class DetectionIn(BaseModel):
    """A detection to record: one canonical finding linked to one imported span (spec 053)."""

    finding_id: str
    trace_id: str
    span_id: str
    note: str | None = None


class DetectionOut(BaseModel):
    """One recorded detection: the link, the span and finding fields, who and when (spec 053)."""

    detection_id: str
    engagement_id: str
    finding_id: str
    rule_id: str | None
    title: str | None
    trace_id: str
    span_id: str
    span_name: str
    span_status: str
    span_started_at: dt.datetime
    span_model: str | None
    note: str | None
    detected_by: str
    detected_by_email: str | None
    detected_at: dt.datetime
