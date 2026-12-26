"""FastAPI dependency helpers."""

from __future__ import annotations

from fastapi import Header, HTTPException, Request

from app.core.exceptions import AuthenticationError
from app.security.authentication import AuthContext, verify_bearer_token
from app.services.container import ServiceContainer


def get_container(request: Request) -> ServiceContainer:
    return request.app.state.container


def get_auth_context(
    request: Request,
    authorization: str | None = Header(default=None),
) -> AuthContext:
    container = get_container(request)
    try:
        return verify_bearer_token(authorization, container.settings)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=exc.message) from exc
