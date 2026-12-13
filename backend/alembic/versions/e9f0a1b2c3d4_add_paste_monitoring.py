"""add paste_terms and paste_hits tables

Revision ID: e9f0a1b2c3d4
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "e9f0a1b2c3d4"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "paste_terms",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("term", sa.String(256), unique=True, nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "paste_hits",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("term", sa.String(256), nullable=False),
        sa.Column("source", sa.String(64), nullable=False),
        sa.Column("url", sa.String(1024), nullable=False),
        sa.Column("snippet", sa.String(256), nullable=False),
        sa.Column("found_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_paste_hits_term", "paste_hits", ["term"])
    op.create_index("ix_paste_hits_found_at", "paste_hits", ["found_at"])


def downgrade() -> None:
    op.drop_table("paste_hits")
    op.drop_table("paste_terms")
