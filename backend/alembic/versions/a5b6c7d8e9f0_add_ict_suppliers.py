"""add ict_suppliers table

Revision ID: a5b6c7d8e9f0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "a5b6c7d8e9f0"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ict_suppliers",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(256), unique=True, nullable=False),
        sa.Column("category", sa.String(64), nullable=True),
        sa.Column("tier", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("contract_ref", sa.String(128), nullable=True),
        sa.Column("contact_email", sa.String(255), nullable=True),
        sa.Column("notes", sa.Text, nullable=True),
        sa.Column("last_reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_review_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ict_suppliers_next_review_at", "ict_suppliers", ["next_review_at"])


def downgrade() -> None:
    op.drop_table("ict_suppliers")
