"""Create MCP OAuth database tables.

Revision ID: 0002_mcp_oauth
Revises: 0001_initial
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_mcp_oauth"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:

    op.create_table(
        "mcp_oauth_clients",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("client_id", sa.String(255), nullable=False, unique=True),
        sa.Column("client_name", sa.String(255), nullable=False),
        sa.Column("redirect_uris", sa.JSON(), nullable=False),
        sa.Column("grant_types", sa.JSON(), nullable=False),
        sa.Column("response_types", sa.JSON(), nullable=False),
        sa.Column(
            "token_endpoint_auth_method",
            sa.String(64),
            nullable=False,
        ),
        sa.Column(
            "application_type",
            sa.String(32),
            nullable=False,
        ),
        sa.Column("client_secret_hash", sa.String(255), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
    )

    op.create_index(
        "ix_mcp_oauth_clients_client_id",
        "mcp_oauth_clients",
        ["client_id"],
    )

    op.create_table(
        "mcp_authorization_codes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "client_id",
            sa.String(36),
            sa.ForeignKey("mcp_oauth_clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("redirect_uri", sa.Text(), nullable=False),
        sa.Column("scope", sa.JSON(), nullable=False),
        sa.Column("code_challenge", sa.String(128), nullable=False),
        sa.Column(
            "code_challenge_method",
            sa.String(10),
            nullable=False,
            server_default="S256",
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_index(
        "ix_mcp_authorization_codes_client_id",
        "mcp_authorization_codes",
        ["client_id"],
    )
    op.create_index(
        "ix_mcp_authorization_codes_user_id",
        "mcp_authorization_codes",
        ["user_id"],
    )

    op.create_table(
        "mcp_access_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "client_id",
            sa.String(36),
            sa.ForeignKey("mcp_oauth_clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("audience", sa.String(512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_index(
        "ix_mcp_access_tokens_client_id",
        "mcp_access_tokens",
        ["client_id"],
    )
    op.create_index(
        "ix_mcp_access_tokens_user_id",
        "mcp_access_tokens",
        ["user_id"],
    )

    op.create_table(
        "mcp_refresh_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("family_id", sa.String(36), nullable=False),
        sa.Column(
            "client_id",
            sa.String(36),
            sa.ForeignKey("mcp_oauth_clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("audience", sa.String(512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "replaced_by_id",
            sa.String(36),
            sa.ForeignKey("mcp_refresh_tokens.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_index(
        "ix_mcp_refresh_tokens_family_id",
        "mcp_refresh_tokens",
        ["family_id"],
    )
    op.create_index(
        "ix_mcp_refresh_tokens_client_id",
        "mcp_refresh_tokens",
        ["client_id"],
    )
    op.create_index(
        "ix_mcp_refresh_tokens_user_id",
        "mcp_refresh_tokens",
        ["user_id"],
    )

    op.create_table(
        "mcp_user_consents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "client_id",
            sa.String(36),
            sa.ForeignKey("mcp_oauth_clients.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "user_id",
            "client_id",
            name="uq_mcp_user_client_consent",
        ),
    )

    op.create_index(
        "ix_mcp_user_consents_user_id",
        "mcp_user_consents",
        ["user_id"],
    )
    op.create_index(
        "ix_mcp_user_consents_client_id",
        "mcp_user_consents",
        ["client_id"],
    )


def downgrade() -> None:

    op.drop_table("mcp_user_consents")
    op.drop_table("mcp_refresh_tokens")
    op.drop_table("mcp_access_tokens")
    op.drop_table("mcp_authorization_codes")

    op.drop_index(
        "ix_mcp_oauth_clients_client_id",
        table_name="mcp_oauth_clients",
    )
    op.drop_table("mcp_oauth_clients")