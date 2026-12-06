"""Add the transient cancel_requested test-run state.

Revision ID: 20261206_0008
Revises: 20261124_0007
Create Date: 2026-12-06
"""

from alembic import op
import sqlalchemy as sa

revision = "20261206_0008"
down_revision = "20261124_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        exists = bind.execute(
            sa.text("SELECT 1 FROM pg_type WHERE typname = 'testrunstatus'")
        ).scalar()
        if exists:
            # SQLAlchemy derives this PostgreSQL enum type name from TestRunStatus.
            with op.get_context().autocommit_block():
                op.execute("ALTER TYPE testrunstatus ADD VALUE IF NOT EXISTS 'cancel_requested'")


def downgrade() -> None:
    # PostgreSQL enum labels cannot be removed safely without rebuilding the type.
    pass
