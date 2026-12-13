"""add dns_records and dns_changes tables

Revision ID: f0a1b2c3d4e5
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "f0a1b2c3d4e5"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dns_records",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("domain", sa.String(256), unique=True, nullable=False),
        sa.Column("last_ips", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "dns_changes",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("domain", sa.String(256), nullable=False),
        sa.Column("added_ips", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("removed_ips", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_dns_records_domain", "dns_records", ["domain"])
    op.create_index("ix_dns_changes_domain", "dns_changes", ["domain"])
    op.create_index("ix_dns_changes_detected_at", "dns_changes", ["detected_at"])


def downgrade() -> None:
    op.drop_table("dns_changes")
    op.drop_table("dns_records")
