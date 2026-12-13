"""add router_snapshots table

Revision ID: b8c9d0e1f2a3
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 02:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "b8c9d0e1f2a3"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "router_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("cpu_load", sa.Integer, nullable=False),
        sa.Column("free_memory", sa.Integer, nullable=False),
        sa.Column("total_memory", sa.Integer, nullable=False),
        sa.Column("uptime", sa.String(64), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("board_name", sa.String(128), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_router_snapshots_captured_at", "router_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("router_snapshots")
