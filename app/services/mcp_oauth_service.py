from __future__ import annotations

import hashlib
import secrets
import uuid

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import (
    MCPOAuthClient,
    MCPAuthorizationCode,
    MCPAccessToken,
    MCPRefreshToken,
    MCPUserConsent,
)


class OAuthError(Exception):
    """Raised when an OAuth operation fails."""


class MCPOAuthService:
    def __init__(self, resource_url: str = "http://localhost:8001/mcp"):
            self.resource_url = resource_url

    ACCESS_TOKEN_MINUTES = 60
    REFRESH_TOKEN_DAYS = 30
    AUTHORIZATION_CODE_MINUTES = 5

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _hash(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()

    @staticmethod
    def _verify_pkce(verifier: str, challenge: str) -> bool:
        import base64

        digest = hashlib.sha256(verifier.encode()).digest()

        calculated = (
            base64.urlsafe_b64encode(digest)
            .decode()
            .rstrip("=")
        )

        return secrets.compare_digest(calculated, challenge)

    def register_client(
        self,
        db: Session,
        client_name: str,
        redirect_uris: list[str],
    ) -> MCPOAuthClient:

        if not client_name or not redirect_uris:
            raise OAuthError("Invalid client registration")

        client = MCPOAuthClient(
            id=str(uuid.uuid4()),
            client_id=secrets.token_urlsafe(32),
            client_name=client_name,
            redirect_uris=redirect_uris,
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
            application_type="web",
            is_active=True,
        )

        db.add(client)
        db.flush()

        return client

    def create_authorization_code(
        self,
        db: Session,
        client_id: str,
        user_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        scopes: list[str] | None = None,
    ) -> str:

        client = db.scalar(
            select(MCPOAuthClient).where(
                MCPOAuthClient.client_id == client_id,
                MCPOAuthClient.is_active.is_(True),
            )
        )

        if not client:
            raise OAuthError("Invalid OAuth client")

        if redirect_uri not in client.redirect_uris:
            raise OAuthError("Invalid redirect URI")

        if code_challenge_method != "S256":
            raise OAuthError("Only S256 PKCE is supported")

        if not code_challenge:
            raise OAuthError("PKCE challenge required")

        raw_code = secrets.token_urlsafe(48)

        authorization_code = MCPAuthorizationCode(
            id=str(uuid.uuid4()),
            code_hash=self._hash(raw_code),
            client_id=client.id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            scope=scopes or [],
            code_challenge=code_challenge,
            code_challenge_method="S256",
            expires_at=self._now() + timedelta(
                minutes=self.AUTHORIZATION_CODE_MINUTES
            ),
        )

        db.add(authorization_code)
        db.flush()

        return raw_code

    def exchange_authorization_code(
        self,
        db: Session,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any]:

        authorization_code = db.scalar(
            select(MCPAuthorizationCode).where(
                MCPAuthorizationCode.code_hash == self._hash(code)
            ).with_for_update()
        )

        if not authorization_code:
            raise OAuthError("Invalid authorization code")

        if authorization_code.consumed_at:
            raise OAuthError("Authorization code already used")

        if authorization_code.expires_at <= self._now():
            raise OAuthError("Authorization code expired")

        client = db.get(MCPOAuthClient, authorization_code.client_id)

        if not client or not client.is_active:
            raise OAuthError("OAuth client inactive")

        if client.client_id != client_id:
            raise OAuthError("Client mismatch")

        if authorization_code.redirect_uri != redirect_uri:
            raise OAuthError("Redirect URI mismatch")

        if not self._verify_pkce(
            code_verifier,
            authorization_code.code_challenge,
        ):
            raise OAuthError("PKCE verification failed")

        authorization_code.consumed_at = self._now()

        access_token = secrets.token_urlsafe(48)
        refresh_token = secrets.token_urlsafe(64)

        access_record = MCPAccessToken(
            id=str(uuid.uuid4()),
            token_hash=self._hash(access_token),
            client_id=client.id,
            user_id=authorization_code.user_id,
            scopes=authorization_code.scope,
            audience=self.resource_url,
            expires_at=self._now() + timedelta(
                minutes=self.ACCESS_TOKEN_MINUTES
            ),
        )

        family_id = str(uuid.uuid4())

        refresh_record = MCPRefreshToken(
            id=str(uuid.uuid4()),
            token_hash=self._hash(refresh_token),
            family_id=family_id,
            client_id=client.id,
            user_id=authorization_code.user_id,
            scopes=authorization_code.scope,
            audience=self.resource_url,
            expires_at=self._now() + timedelta(
                days=self.REFRESH_TOKEN_DAYS
            ),
        )

        db.add_all([access_record, refresh_record])
        db.flush()

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": self.ACCESS_TOKEN_MINUTES * 60,
            "refresh_token": refresh_token,
            "scope": " ".join(authorization_code.scope or []),
        }

    def refresh_access_token(
        self,
        db: Session,
        refresh_token: str,
        client_id: str,
    ) -> dict[str, Any]:

        record = db.scalar(
            select(MCPRefreshToken).where(
                MCPRefreshToken.token_hash == self._hash(refresh_token)
            ).with_for_update()
        )

        if not record:
            raise OAuthError("Invalid refresh token")

        if record.revoked_at:
            # Refresh-token reuse: revoke the entire token family.
            family = db.scalars(
                select(MCPRefreshToken).where(
                    MCPRefreshToken.family_id == record.family_id
                ).with_for_update()
            ).all()

            now = self._now()

            for token in family:
                token.revoked_at = now

            db.commit()
            raise OAuthError("Refresh token reuse detected")

        if record.expires_at <= self._now():
            raise OAuthError("Refresh token expired")

        client = db.get(MCPOAuthClient, record.client_id)

        if (
            not client
            or not client.is_active
            or client.client_id != client_id
        ):
            raise OAuthError("Invalid OAuth client")

        new_access = secrets.token_urlsafe(48)
        new_refresh = secrets.token_urlsafe(64)

        access_record = MCPAccessToken(
            id=str(uuid.uuid4()),
            token_hash=self._hash(new_access),
            client_id=record.client_id,
            user_id=record.user_id,
            scopes=record.scopes,
            audience=record.audience,
            expires_at=self._now() + timedelta(
                minutes=self.ACCESS_TOKEN_MINUTES
            ),
        )

        new_refresh_record = MCPRefreshToken(
            id=str(uuid.uuid4()),
            token_hash=self._hash(new_refresh),
            family_id=record.family_id,
            client_id=record.client_id,
            user_id=record.user_id,
            scopes=record.scopes,
            audience=record.audience,
            expires_at=self._now() + timedelta(
                days=self.REFRESH_TOKEN_DAYS
            ),
        )

        record.revoked_at = self._now()
        record.replaced_by_id = new_refresh_record.id

        db.add_all([access_record, new_refresh_record])
        db.flush()

        return {
            "access_token": new_access,
            "token_type": "Bearer",
            "expires_in": self.ACCESS_TOKEN_MINUTES * 60,
            "refresh_token": new_refresh,
            "scope": " ".join(record.scopes or []),
        }

    def verify_access_token(
        self,
        db: Session,
        token: str,
    ) -> MCPAccessToken:

        record = db.scalar(
            select(MCPAccessToken).where(
                MCPAccessToken.token_hash == self._hash(token)
            )
        )

        if not record:
            raise OAuthError("Invalid access token")

        if record.revoked_at:
            raise OAuthError("Access token revoked")

        if record.expires_at <= self._now():
            raise OAuthError("Access token expired")

        client = db.get(MCPOAuthClient, record.client_id)

        if not client or not client.is_active:
            raise OAuthError("OAuth client inactive")

        return record