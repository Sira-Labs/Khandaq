"""Incident detections (spec 053): canonical findings linked to imported spans by a member.

One row per recorded detection (``incident_detections``): the finding, the span (trace and span
id), the member who recorded it, when, and an optional note. Both ends are composite foreign keys
so a link can never cross engagements; one finding links a span once.

Revision ID: 0018_incident_detections
Revises: 0017_incident_traces
Create Date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0018_incident_detections"
down_revision = "0017_incident_traces"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0001 is a create_all baseline over the live models: on a fresh database the table exists.
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "incident_detections" not in tables:
        op.create_table(
            "incident_detections",
            sa.Column("id", sa.Text(), primary_key=True),
            sa.Column("engagement_id", sa.Text(), sa.ForeignKey("engagements.id"), nullable=False),
            sa.Column("finding_id", sa.Text(), nullable=False),
            sa.Column("trace_id", sa.Text(), nullable=False),
            sa.Column("span_id", sa.Text(), nullable=False),
            sa.Column("note", sa.Text(), nullable=True),
            sa.Column("detected_by", sa.Text(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.ForeignKeyConstraint(
                ["engagement_id", "finding_id"],
                ["findings.engagement_id", "findings.id"],
                name="fk_incident_detections_finding",
            ),
            sa.ForeignKeyConstraint(
                ["engagement_id", "trace_id", "span_id"],
                [
                    "incident_spans.engagement_id",
                    "incident_spans.trace_id",
                    "incident_spans.span_id",
                ],
                name="fk_incident_detections_span",
            ),
            sa.UniqueConstraint(
                "engagement_id",
                "finding_id",
                "trace_id",
                "span_id",
                name="uq_incident_detections_link",
            ),
            sa.CheckConstraint(
                "note IS NULL OR (char_length(note) BETWEEN 1 AND 2000 AND btrim(note) <> '')",
                name="ck_incident_detections_note",
            ),
        )
        op.create_index(
            "ix_incident_detections_engagement_created",
            "incident_detections",
            ["engagement_id", "created_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    if "incident_detections" in tables:
        if bind.execute(sa.text("SELECT count(*) FROM incident_detections")).scalar():
            # Dropping the table would erase recorded detections.
            raise RuntimeError(
                "incident_detections holds recorded detections; refusing to downgrade past 0018"
            )
        op.drop_table("incident_detections")
