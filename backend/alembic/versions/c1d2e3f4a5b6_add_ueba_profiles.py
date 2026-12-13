"""add ueba_profiles table

Revision ID: c1d2e3f4a5b6
Revises: d4e5f6a7b8c9
Create Date: 2026-12-13 00:00:00.000000
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "c1d2e3f4a5b6"
down_revision: Union[str, Sequence[str], None] = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ueba_profiles",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("subject_key", sa.String(255), nullable=False, unique=True),
        sa.Column("profile", sa.JSON, nullable=False, server_default="{}"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ueba_profiles_subject_key", "ueba_profiles", ["subject_key"])


def downgrade() -> None:
    op.drop_table("ueba_profiles")
