"""add wan_snapshots table

Revision ID: f2a3b4c5d6e7
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 02:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "f2a3b4c5d6e7"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wan_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("ping_up", sa.Boolean, nullable=False),
        sa.Column("avg_latency_ms", sa.Float, nullable=True),
        sa.Column("http_up", sa.Boolean, nullable=False),
        sa.Column("http_latency_ms", sa.Float, nullable=True),
        sa.Column("download_mbps", sa.Float, nullable=True),
        sa.Column("upload_mbps", sa.Float, nullable=True),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_wan_snapshots_captured_at", "wan_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("wan_snapshots")
