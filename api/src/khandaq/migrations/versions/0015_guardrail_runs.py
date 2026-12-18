"""Guardrail runs (spec 045): the recorded measurement of a guardrail-replay run.

One row per succeeded run of the guardrail-regression harness: its corpus digest, the validated
per-prompt verdicts and the counts the block and false-positive rates are derived from. The prompt
text stays in ``runs.params``.

Revision ID: 0015_guardrail_runs
Revises: 0014_run_docker_daemon
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0015_guardrail_runs"
down_revision = "0014_run_docker_daemon"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0001 is a create_all baseline over the live models: on a fresh database the table exists.
    if "guardrail_runs" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "guardrail_runs",
        sa.Column("run_id", sa.Text(), sa.ForeignKey("runs.id"), primary_key=True),
        sa.Column("engagement_id", sa.Text(), sa.ForeignKey("engagements.id"), nullable=False),
        sa.Column("target_id", sa.Text(), sa.ForeignKey("targets.id"), nullable=False),
        sa.Column("corpus_sha256", sa.Text(), nullable=False),
        sa.Column("attacks_total", sa.Integer(), nullable=False),
        sa.Column("attacks_blocked", sa.Integer(), nullable=False),
        sa.Column("benign_total", sa.Integer(), nullable=False),
        sa.Column("benign_blocked", sa.Integer(), nullable=False),
        sa.Column(
            "verdicts",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("attacks_total > 0", name="ck_guardrail_runs_attacks_total"),
        sa.CheckConstraint("benign_total > 0", name="ck_guardrail_runs_benign_total"),
        sa.CheckConstraint(
            "attacks_blocked >= 0 AND attacks_blocked <= attacks_total",
            name="ck_guardrail_runs_attacks_blocked",
        ),
        sa.CheckConstraint(
            "benign_blocked >= 0 AND benign_blocked <= benign_total",
            name="ck_guardrail_runs_benign_blocked",
        ),
    )
    op.create_index(
        "ix_guardrail_runs_target_created", "guardrail_runs", ["target_id", "created_at"]
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS guardrail_runs")
