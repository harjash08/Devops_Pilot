"""change workflow run id to bigint

Revision ID: 254a20b26842
Revises: 0002_mcp_oauth
Create Date: 2026-12-25 21:49:28.627238
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = '254a20b26842'
down_revision = '0002_mcp_oauth'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "workflow_analyses",
        "run_id",
        existing_type=sa.Integer(),
        type_=sa.BigInteger(),
        existing_nullable=False,
    )


def downgrade() -> None:
    op.alter_column(
        "workflow_analyses",
        "run_id",
        existing_type=sa.BigInteger(),
        type_=sa.Integer(),
        existing_nullable=False,
    )