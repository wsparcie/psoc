"""add docker_snapshots table

Revision ID: f6a7b8c9d0e1
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 01:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "docker_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("container_id", sa.String(12), nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("image", sa.String(512), nullable=False),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("health", sa.String(32), nullable=False),
        sa.Column("status", sa.String(256), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_docker_snapshots_container_id", "docker_snapshots", ["container_id"])
    op.create_index("ix_docker_snapshots_captured_at", "docker_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("docker_snapshots")
