"""A run remembers the image reference it was started from (spec 058): ``runs.adapter_image``.

The tag reference the adapter manifest names, or ``repo@sha256:<digest>`` when the image is
pinned by the manifest or by ``KHANDAQ_ADAPTER_DIGESTS``. Written with ``docker_daemon`` before
the run's first container exists; null for builtin, rejected and older runs.

Revision ID: 0020_run_adapter_image
Revises: 0019_api_token_expiry
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0020_run_adapter_image"
down_revision = "0019_api_token_expiry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0001 is a create_all baseline over the live models: on a fresh database the column exists.
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("runs")}
    if "adapter_image" not in columns:
        op.add_column("runs", sa.Column("adapter_image", sa.Text(), nullable=True))


def downgrade() -> None:
    op.execute("ALTER TABLE runs DROP COLUMN IF EXISTS adapter_image")
