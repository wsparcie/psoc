"""add tls_endpoints and tls_check_results tables

Revision ID: a1b2c3d4e5f6
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "d1c8eb790556"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tls_endpoints",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("host", sa.String(256), nullable=False),
        sa.Column("port", sa.Integer, nullable=False, server_default="443"),
        sa.Column("label", sa.String(256), nullable=True),
        sa.Column("last_days_remaining", sa.Integer, nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "tls_check_results",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("endpoint_id", sa.Integer, nullable=False),
        sa.Column("host", sa.String(256), nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("subject_cn", sa.String(512), nullable=True),
        sa.Column("issuer", sa.String(512), nullable=True),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("days_remaining", sa.Integer, nullable=True),
        sa.Column("expired", sa.Boolean, nullable=False, server_default="false"),
        sa.Column("san", sa.JSON, nullable=False, server_default="[]"),
        sa.Column("error", sa.Text, nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_tls_endpoints_host", "tls_endpoints", ["host"])
    op.create_index("ix_tls_check_results_endpoint_id", "tls_check_results", ["endpoint_id"])
    op.create_index("ix_tls_check_results_checked_at", "tls_check_results", ["checked_at"])


def downgrade() -> None:
    op.drop_table("tls_check_results")
    op.drop_table("tls_endpoints")
