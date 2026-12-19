"""Guardrail alerts (spec 048): the outbox beside the campaign alerts.

A guardrail replay whose drift is worsened queues one alert row per enabled channel like a
worsened campaign diff does. ``alert_outbox`` gains a nullable ``guardrail_run_id`` and lets
``campaign_id``/``diff_id`` be null when it is set; a check keeps a row to exactly one source and
one unique constraint per source and channel keeps one row per channel. Existing campaign alerts
are unchanged.

Revision ID: 0016_guardrail_alert
Revises: 0015_guardrail_runs
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0016_guardrail_alert"
down_revision = "0015_guardrail_runs"
branch_labels = None
depends_on = None

TABLE = "alert_outbox"
COLUMN = "guardrail_run_id"
FK = "fk_alert_outbox_guardrail_run"
UNIQUE = "uq_alert_outbox_guardrail_channel"
SOURCE = "ck_alert_outbox_source"
PAIR = "ck_alert_outbox_campaign_pair"


def _columns(bind) -> dict[str, dict]:
    return {c["name"]: c for c in sa.inspect(bind).get_columns(TABLE)}


def _checks(bind) -> set[str]:
    return {c["name"] for c in sa.inspect(bind).get_check_constraints(TABLE)}


def _uniques(bind) -> set[str]:
    return {u["name"] for u in sa.inspect(bind).get_unique_constraints(TABLE)}


def upgrade() -> None:
    # 0001 is a create_all baseline over the live models: on a fresh database the column and the
    # constraints already exist, so each step is guarded and both paths converge.
    bind = op.get_bind()
    columns = _columns(bind)
    if COLUMN not in columns:
        op.add_column(TABLE, sa.Column(COLUMN, sa.Text(), nullable=True))
        op.create_foreign_key(FK, TABLE, "guardrail_runs", [COLUMN], ["run_id"])
    for name in ("campaign_id", "diff_id"):
        if not columns[name]["nullable"]:
            op.alter_column(TABLE, name, existing_type=sa.Text(), nullable=True)
    checks = _checks(bind)
    if SOURCE not in checks:
        op.create_check_constraint(
            SOURCE, TABLE, "(diff_id IS NOT NULL)::int + (guardrail_run_id IS NOT NULL)::int = 1"
        )
    if PAIR not in checks:
        op.create_check_constraint(PAIR, TABLE, "(diff_id IS NULL) = (campaign_id IS NULL)")
    if UNIQUE not in _uniques(bind):
        op.create_unique_constraint(UNIQUE, TABLE, [COLUMN, "channel"])


def downgrade() -> None:
    bind = op.get_bind()
    if bind.execute(sa.text(f"SELECT count(*) FROM {TABLE} WHERE {COLUMN} IS NOT NULL")).scalar():
        # Dropping the column would erase alert history; keeping it would break the old shape.
        raise RuntimeError("alert_outbox holds guardrail alerts; refusing to downgrade past 0016")
    checks = _checks(bind)
    if SOURCE in checks:
        op.drop_constraint(SOURCE, TABLE, type_="check")
    if PAIR in checks:
        op.drop_constraint(PAIR, TABLE, type_="check")
    if UNIQUE in _uniques(bind):
        op.drop_constraint(UNIQUE, TABLE, type_="unique")
    if COLUMN in _columns(bind):
        op.drop_constraint(FK, TABLE, type_="foreignkey")
        op.drop_column(TABLE, COLUMN)
    for name in ("campaign_id", "diff_id"):
        op.alter_column(TABLE, name, existing_type=sa.Text(), nullable=False)
