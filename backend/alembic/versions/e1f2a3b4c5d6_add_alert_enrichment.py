"""add alert enrichment fields

Revision ID: e1f2a3b4c5d6
Revises: d4ede3043de2
Create Date: 2026-12-13
"""
from alembic import op
import sqlalchemy as sa

revision = "e1f2a3b4c5d6"
down_revision = "d4ede3043de2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("vlan_id", sa.Integer(), nullable=True))
    op.add_column("alerts", sa.Column("mac_address", sa.String(32), nullable=True))
    op.add_column("alerts", sa.Column("mac_vendor", sa.String(128), nullable=True))
    op.add_column("alerts", sa.Column("device_hostname", sa.String(255), nullable=True))
    op.add_column("alerts", sa.Column("device_ip", sa.String(64), nullable=True))
    op.add_column("alerts", sa.Column("subnet_known", sa.Boolean(), nullable=True))
    op.add_column("alerts", sa.Column("classification", sa.String(64), nullable=True))
    op.add_column("alerts", sa.Column("enrichment", sa.JSON(), nullable=True))
    op.add_column("alerts", sa.Column("investigation", sa.JSON(), nullable=True))


def downgrade() -> None:
    for col in [
        "investigation", "enrichment", "classification",
        "subnet_known", "device_ip", "device_hostname",
        "mac_vendor", "mac_address", "vlan_id",
    ]:
        op.drop_column("alerts", col)
