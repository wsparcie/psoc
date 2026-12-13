"""add syslog_entries table

Revision ID: c9d0e1f2a3b4
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 02:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "c9d0e1f2a3b4"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "syslog_entries",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("facility", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("severity_num", sa.Integer, nullable=False),
        sa.Column("hostname", sa.String(256), nullable=False),
        sa.Column("message", sa.Text, nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_syslog_entries_severity", "syslog_entries", ["severity"])
    op.create_index("ix_syslog_entries_hostname", "syslog_entries", ["hostname"])
    op.create_index("ix_syslog_entries_received_at", "syslog_entries", ["received_at"])


def downgrade() -> None:
    op.drop_table("syslog_entries")
