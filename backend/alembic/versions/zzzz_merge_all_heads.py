"""merge all branch heads into one

Revision ID: zzzz_merge_all_heads
Revises: (all heads)
Create Date: 2026-12-14 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa

revision: str = "zzzz_merge_all_heads"
down_revision = (
    '16e383f1b73f', '44a4d97ccd83', '616708516b75', '680c2b8ced95',
    '70439226a440', '7a6173805d91', '7b4e2fd45278', '8293ae4832da',
    '88ff3e732244', '8f424ad3e0e7', '9a5d992e3769', 'a1b2c3d4e5f6',
    'a3b4c5d6e7f8', 'a5b6c7d8e9f0', 'a7b8c9d0e1f2', 'aded1d99bdb5',
    'b1c2d3e4f5a6', 'b2c3d4e5f6a7', 'b6c7d8e9f0a1', 'b8c9d0e1f2a3',
    'be50b94b0187', 'c1d2e3f4a5b6', 'c3d4e5f6a7b8', 'c40933026193',
    'c4bcc08dcbf6', 'c7d8e9f0a1b2', 'c9d0e1f2a3b4', 'cf9b7c1cdf09',
    'd0e1f2a3b4c5', 'd1c8eb790556', 'd2e3f4a5b6c7', 'd4e5f6a7b8c9',
    'd4e5f6a7b8c9up', 'd8e9f0a1b2c3', 'e1f2a3b4c5d6', 'e3f4a5b6c7d8',
    'e5f6a7b8c9d0', 'e9f0a1b2c3d4', 'f0a1b2c3d4e5', 'f1a2b3c4d5e6',
    'f2a3b4c5d6e7', 'f4a5b6c7d8e9', 'f6a7b8c9d0e1', 'fc78f99b8c0b',
)
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
