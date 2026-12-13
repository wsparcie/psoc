"""add container_scans and container_vulns tables

Revision ID: b2c3d4e5f6a7
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "b2c3d4e5f6a7"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "container_scans",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("image", sa.String(512), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="running"),
        sa.Column("vuln_count", sa.Integer, nullable=True),
        sa.Column("critical_count", sa.Integer, nullable=True),
        sa.Column("high_count", sa.Integer, nullable=True),
        sa.Column("error", sa.Text, nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "container_vulns",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("scan_id", sa.Integer, nullable=False),
        sa.Column("vuln_id", sa.String(64), nullable=False),
        sa.Column("pkg_name", sa.String(256), nullable=False),
        sa.Column("installed_version", sa.String(128), nullable=False),
        sa.Column("fixed_version", sa.String(128), nullable=True),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("title", sa.Text, nullable=True),
        sa.Column("cvss_score", sa.Float, nullable=True),
    )
    op.create_index("ix_container_scans_image", "container_scans", ["image"])
    op.create_index("ix_container_scans_started_at", "container_scans", ["started_at"])
    op.create_index("ix_container_vulns_scan_id", "container_vulns", ["scan_id"])


def downgrade() -> None:
    op.drop_table("container_vulns")
    op.drop_table("container_scans")
