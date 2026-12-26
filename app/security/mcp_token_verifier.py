from __future__ import annotations

from mcp.server.auth.provider import AccessToken, TokenVerifier
from sqlalchemy import select

from app.database.models import User, MCPOAuthClient
from app.services.mcp_oauth_service import MCPOAuthService
from app.services.container import ServiceContainer


class DevOpsPilotTokenVerifier(TokenVerifier):
    def __init__(
        self,
        container: ServiceContainer,
        resource_url: str,
    ) -> None:
        self.container = container
        self.resource_url = resource_url
        self.oauth_service = MCPOAuthService(
            resource_url=resource_url
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            with self.container.db.session() as db:
                record = self.oauth_service.verify_access_token(db, token)

                # Reject tokens issued for another resource.
                if record.audience != self.resource_url:
                    return None

                # Verify the associated OAuth client.
                client = db.get(MCPOAuthClient, record.client_id)

                if not client or not client.is_active:
                    return None

                # Verify the associated DevOpsPilot user.
                user = db.get(User, record.user_id)

                if not user or not user.is_active:
                    return None

                return AccessToken(
                    token=token,
                    client_id=client.client_id,
                    scopes=record.scopes or [],
                    expires_at=int(record.expires_at.timestamp()),
                    resource=record.audience,
                    subject=record.user_id,
                    claims={"user_id": record.user_id},
                )

        except Exception:
            return None