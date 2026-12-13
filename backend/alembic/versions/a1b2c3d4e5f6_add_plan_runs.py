"""add plan runs and steps

Revision ID: a1b2c3d4e5f6
Revises: 616708516b75
Create Date: 2026-12-11 19:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "8293ae4832da"
down_revision: Union[str, Sequence[str], None] = '616708516b75'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'plan_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('target', sa.String(length=1024), nullable=False),
        sa.Column('goal', sa.Text(), nullable=True),
        sa.Column(
            'status',
            sa.Enum(
                'planning',
                'awaiting_approval',
                'completed',
                'failed',
                'stopped',
                name='planstatus',
                native_enum=False,
            ),
            nullable=False,
        ),
        sa.Column('max_steps', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'plan_steps',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('run_id', sa.Integer(), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('tool', sa.String(length=64), nullable=False),
        sa.Column('target', sa.String(length=1024), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=True),
        sa.Column('approved', sa.Boolean(), nullable=False),
        sa.Column('executed', sa.Boolean(), nullable=False),
        sa.Column('observation', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['run_id'], ['plan_runs.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        op.f('ix_plan_steps_run_id'), 'plan_steps', ['run_id'], unique=False
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_plan_steps_run_id'), table_name='plan_steps')
    op.drop_table('plan_steps')
    op.drop_table('plan_runs')
