"""add ups_snapshots table

Revision ID: a3b4c5d6e7f8
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 02:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "a3b4c5d6e7f8"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ups_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("status", sa.String(64), nullable=False),
        sa.Column("battery_charge", sa.Float, nullable=True),
        sa.Column("battery_runtime", sa.Integer, nullable=True),
        sa.Column("load", sa.Float, nullable=True),
        sa.Column("input_voltage", sa.Float, nullable=True),
        sa.Column("on_battery", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("low_battery", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ups_snapshots_captured_at", "ups_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("ups_snapshots")
