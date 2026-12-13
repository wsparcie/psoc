"""add dns_stats_snapshots table

Revision ID: d0e1f2a3b4c5
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 02:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "d0e1f2a3b4c5"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dns_stats_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("total_queries", sa.Integer, nullable=False),
        sa.Column("blocked_queries", sa.Integer, nullable=False),
        sa.Column("block_percent", sa.Float, nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_dns_stats_snapshots_captured_at", "dns_stats_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("dns_stats_snapshots")
