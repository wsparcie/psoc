"""add alert_exceptions table and suppressed column to alerts

Revision ID: d2e3f4a5b6c7
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "d2e3f4a5b6c7"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("suppressed", sa.Boolean, nullable=False, server_default="false"))
    op.create_index("ix_alerts_suppressed", "alerts", ["suppressed"])

    op.create_table(
        "alert_exceptions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("rule_id", sa.String(128), nullable=True),
        sa.Column("field", sa.String(64), nullable=False),
        sa.Column("value", sa.String(256), nullable=False),
        sa.Column("reason", sa.Text, nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("suppressed_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_by", sa.String(128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alert_exceptions_rule_id", "alert_exceptions", ["rule_id"])


def downgrade() -> None:
    op.drop_table("alert_exceptions")
    op.drop_index("ix_alerts_suppressed", "alerts")
    op.drop_column("alerts", "suppressed")
