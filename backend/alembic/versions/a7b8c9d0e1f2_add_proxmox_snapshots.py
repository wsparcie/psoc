"""add proxmox_snapshots table

Revision ID: a7b8c9d0e1f2
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 01:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "a7b8c9d0e1f2"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "proxmox_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("vmid", sa.Integer, nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("node", sa.String(64), nullable=False),
        sa.Column("vm_type", sa.String(8), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("cpu", sa.Float, nullable=True),
        sa.Column("mem_mb", sa.Float, nullable=True),
        sa.Column("maxmem_mb", sa.Float, nullable=True),
        sa.Column("uptime_s", sa.Integer, nullable=True),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_proxmox_snapshots_vmid", "proxmox_snapshots", ["vmid"])
    op.create_index("ix_proxmox_snapshots_captured_at", "proxmox_snapshots", ["captured_at"])


def downgrade() -> None:
    op.drop_table("proxmox_snapshots")
