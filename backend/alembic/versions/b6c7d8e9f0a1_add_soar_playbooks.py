"""add playbooks and playbook_runs tables

Revision ID: b6c7d8e9f0a1
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "b6c7d8e9f0a1"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "playbooks",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(128), unique=True, nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("priority", sa.Integer, nullable=False, server_default="100"),
        sa.Column("stop_on_match", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("conditions", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("actions", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("run_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "playbook_runs",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("playbook_id", sa.Integer,
                  sa.ForeignKey("playbooks.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.Integer,
                  sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="success"),
        sa.Column("action_log", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("triggered_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_playbook_runs_playbook_id", "playbook_runs", ["playbook_id"])
    op.create_index("ix_playbook_runs_alert_id", "playbook_runs", ["alert_id"])


def downgrade() -> None:
    op.drop_table("playbook_runs")
    op.drop_table("playbooks")
