"""API tokens expire (spec 055): ``api_tokens.expires_at``, never null.

An install upgraded from 0018 keeps every token row and its hash; each row's expiry is set to
90 days after its creation, so a token minted more than 90 days before the upgrade is already
expired and must be re-minted. A fresh database (0001's creation-time baseline) already has the
column.

Revision ID: 0019_api_token_expiry
Revises: 0018_incident_detections
Create Date: 2026-12-21
"""

from __future__ import annotations

from alembic import op

revision = "0019_api_token_expiry"
down_revision = "0018_incident_detections"
branch_labels = None
depends_on = None

BACKFILL_DAYS = 90


def upgrade() -> None:
    op.execute("ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS expires_at timestamptz")
    op.execute(
        "UPDATE api_tokens SET expires_at = created_at + make_interval(days => "
        f"{BACKFILL_DAYS}) WHERE expires_at IS NULL"
    )
    op.execute("ALTER TABLE api_tokens ALTER COLUMN expires_at SET NOT NULL")


def downgrade() -> None:
    op.execute("ALTER TABLE api_tokens DROP COLUMN IF EXISTS expires_at")
