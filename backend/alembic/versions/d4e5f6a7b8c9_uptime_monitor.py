"""add uptime_monitors and uptime_results tables

Revision ID: d4e5f6a7b8c9_up
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 01:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "d4e5f6a7b8c9up"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "uptime_monitors",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("host", sa.String(256), nullable=False),
        sa.Column("check_type", sa.String(16), nullable=False, server_default="ping"),
        sa.Column("port", sa.Integer, nullable=True),
        sa.Column("path", sa.String(512), nullable=True),
        sa.Column("last_up", sa.Boolean, nullable=True),
        sa.Column("last_latency_ms", sa.Float, nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "uptime_results",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("monitor_id", sa.Integer, nullable=False),
        sa.Column("host", sa.String(256), nullable=False),
        sa.Column("check_type", sa.String(16), nullable=False),
        sa.Column("up", sa.Boolean, nullable=False),
        sa.Column("latency_ms", sa.Float, nullable=True),
        sa.Column("status_code", sa.Integer, nullable=True),
        sa.Column("error", sa.Text, nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_uptime_monitors_host", "uptime_monitors", ["host"])
    op.create_index("ix_uptime_results_monitor_id", "uptime_results", ["monitor_id"])
    op.create_index("ix_uptime_results_checked_at", "uptime_results", ["checked_at"])


def downgrade() -> None:
    op.drop_table("uptime_results")
    op.drop_table("uptime_monitors")
