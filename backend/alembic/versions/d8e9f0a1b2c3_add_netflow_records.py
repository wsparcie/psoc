"""add netflow_records table

Revision ID: d8e9f0a1b2c3
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "d8e9f0a1b2c3"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "netflow_records",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("src_ip", sa.String(45), nullable=True),
        sa.Column("dst_ip", sa.String(45), nullable=True),
        sa.Column("src_port", sa.Integer, nullable=True),
        sa.Column("dst_port", sa.Integer, nullable=True),
        sa.Column("protocol", sa.String(16), nullable=True),
        sa.Column("bytes", sa.Integer, nullable=False, server_default="0"),
        sa.Column("packets", sa.Integer, nullable=False, server_default="0"),
        sa.Column("start_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("end_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer, nullable=True),
        sa.Column("flags", sa.Integer, nullable=True),
        sa.Column("tos", sa.Integer, nullable=True),
    )
    op.create_index("ix_netflow_records_src_ip", "netflow_records", ["src_ip"])
    op.create_index("ix_netflow_records_dst_ip", "netflow_records", ["dst_ip"])
    op.create_index("ix_netflow_records_start_time", "netflow_records", ["start_time"])


def downgrade() -> None:
    op.drop_table("netflow_records")
