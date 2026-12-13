"""add sigma_rules table

Revision ID: b1c2d3e4f5a6
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b1c2d3e4f5a6"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sigma_rules",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("sigma_id", sa.String(64), nullable=True, unique=True),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("severity", sa.String(16), nullable=False, server_default="low"),
        sa.Column("status", sa.String(32), nullable=False, server_default="experimental"),
        sa.Column("log_category", sa.String(64), nullable=True),
        sa.Column("log_product", sa.String(64), nullable=True),
        sa.Column("log_service", sa.String(64), nullable=True),
        sa.Column("mitre_techniques", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("native_condition", sa.JSON, nullable=False),
        sa.Column("raw_sigma", sa.JSON, nullable=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_sigma_rules_enabled", "sigma_rules", ["enabled"])


def downgrade() -> None:
    op.drop_table("sigma_rules")
