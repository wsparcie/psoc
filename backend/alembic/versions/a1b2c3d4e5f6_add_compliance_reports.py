"""add compliance_reports table

Revision ID: a1b2c3d4e5f6
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "compliance_reports",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("regulation", sa.String(16), nullable=False),  # nis2, ksc, gdpr, dora
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("severity", sa.String(16), nullable=True),  # low/medium/high/critical
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("affected_systems", sa.Text, nullable=True),
        sa.Column("root_cause", sa.Text, nullable=True),
        sa.Column("impact", sa.Text, nullable=True),
        sa.Column("containment_actions", sa.Text, nullable=True),
        sa.Column("lessons_learned", sa.Text, nullable=True),
        # timestamps
        sa.Column("incident_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        # who
        sa.Column("created_by", sa.String(128), nullable=True),
        sa.Column("submitted_by", sa.String(128), nullable=True),
        # computed deadline cache (JSON {milestone: iso_string})
        sa.Column("deadlines", sa.JSON, nullable=True),
        # optional link to alert
        sa.Column("alert_id", sa.Integer, sa.ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True),
    )
    op.create_index("ix_compliance_reports_regulation", "compliance_reports", ["regulation"])
    op.create_index("ix_compliance_reports_status", "compliance_reports", ["status"])


def downgrade() -> None:
    op.drop_table("compliance_reports")
