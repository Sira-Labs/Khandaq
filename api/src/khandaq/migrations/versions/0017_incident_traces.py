"""Incident traces (spec 049): the trace imports and the spans they kept.

One row per accepted import of a trace export (``trace_imports``) and one row per kept span
(``incident_spans``): identifiers, timing, the documented ``gen_ai.*`` scalars, token counts and
a digest of what the span carried. Prompt and completion text is never stored.

Revision ID: 0017_incident_traces
Revises: 0016_guardrail_alert
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0017_incident_traces"
down_revision = "0016_guardrail_alert"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0001 is a create_all baseline over the live models: on a fresh database the tables exist.
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "trace_imports" not in tables:
        op.create_table(
            "trace_imports",
            sa.Column("id", sa.Text(), primary_key=True),
            sa.Column("engagement_id", sa.Text(), sa.ForeignKey("engagements.id"), nullable=False),
            sa.Column("source", sa.Text(), nullable=False),
            sa.Column("payload_sha256", sa.Text(), nullable=False),
            sa.Column("payload_bytes", sa.Integer(), nullable=False),
            sa.Column("spans_total", sa.Integer(), nullable=False),
            sa.Column("spans_kept", sa.Integer(), nullable=False),
            sa.Column("spans_stored", sa.Integer(), nullable=False),
            sa.Column("spans_duplicate", sa.Integer(), nullable=False),
            sa.Column("spans_skipped", sa.Integer(), nullable=False),
            sa.Column("traces", sa.Integer(), nullable=False),
            sa.Column("imported_by", sa.Text(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.CheckConstraint(
                "source in ('otel-genai','langfuse')", name="ck_trace_imports_source"
            ),
            sa.CheckConstraint("payload_bytes > 0", name="ck_trace_imports_payload_bytes"),
            sa.CheckConstraint(
                "spans_total >= 0 AND spans_kept >= 0 AND spans_stored >= 0 "
                "AND spans_duplicate >= 0 AND spans_skipped >= 0 AND traces >= 0",
                name="ck_trace_imports_counts",
            ),
            sa.CheckConstraint(
                "spans_stored + spans_duplicate = spans_kept "
                "AND spans_kept + spans_skipped = spans_total",
                name="ck_trace_imports_counts_add_up",
            ),
        )
        op.create_index(
            "ix_trace_imports_engagement_created", "trace_imports", ["engagement_id", "created_at"]
        )
    if "incident_spans" not in tables:
        op.create_table(
            "incident_spans",
            sa.Column("id", sa.Text(), primary_key=True),
            sa.Column("engagement_id", sa.Text(), sa.ForeignKey("engagements.id"), nullable=False),
            sa.Column("import_id", sa.Text(), sa.ForeignKey("trace_imports.id"), nullable=False),
            sa.Column("trace_id", sa.Text(), nullable=False),
            sa.Column("span_id", sa.Text(), nullable=False),
            sa.Column("parent_span_id", sa.Text(), nullable=True),
            sa.Column("name", sa.Text(), nullable=False),
            sa.Column("operation", sa.Text(), nullable=True),
            sa.Column("system", sa.Text(), nullable=True),
            sa.Column("model", sa.Text(), nullable=True),
            sa.Column("status", sa.Text(), nullable=False, server_default="unset"),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("ended_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("input_tokens", sa.Integer(), nullable=True),
            sa.Column("output_tokens", sa.Integer(), nullable=True),
            sa.Column("content_sha256", sa.Text(), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.CheckConstraint("status in ('unset','ok','error')", name="ck_incident_spans_status"),
            sa.CheckConstraint("ended_at >= started_at", name="ck_incident_spans_time_order"),
            sa.CheckConstraint(
                "(input_tokens IS NULL OR input_tokens >= 0) "
                "AND (output_tokens IS NULL OR output_tokens >= 0)",
                name="ck_incident_spans_tokens",
            ),
            sa.UniqueConstraint(
                "engagement_id", "trace_id", "span_id", name="uq_incident_spans_trace_span"
            ),
        )
        op.create_index(
            "ix_incident_spans_engagement_started",
            "incident_spans",
            ["engagement_id", "started_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    if "incident_spans" in tables:
        if bind.execute(sa.text("SELECT count(*) FROM incident_spans")).scalar():
            # Dropping the tables would erase imported incident telemetry.
            raise RuntimeError(
                "incident_spans holds imported spans; refusing to downgrade past 0017"
            )
    if "trace_imports" in tables:
        # An accepted import with no kept span still has an import row (its counts and payload
        # digest): history too, so the downgrade refuses while any import record exists.
        if bind.execute(sa.text("SELECT count(*) FROM trace_imports")).scalar():
            raise RuntimeError(
                "trace_imports holds import records; refusing to downgrade past 0017"
            )
    # incident_spans references trace_imports, so it goes first.
    if "incident_spans" in tables:
        op.drop_table("incident_spans")
    if "trace_imports" in tables:
        op.drop_table("trace_imports")
