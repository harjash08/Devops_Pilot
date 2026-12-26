"""Authentication context and JWT/Bearer verification helpers."""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import jwt

from app.core.config import Settings
from app.core.exceptions import AuthenticationError


@dataclass(frozen=True)
class AuthContext:
    """Authenticated caller identity passed into authorization checks."""

    user_id: str
    github_login: str | None = None
    scopes: frozenset[str] = field(default_factory=lambda: frozenset({"read"}))
    is_authenticated: bool = True


def create_access_token(
    *,
    subject: str,
    secret_key: str,
    github_login: str | None = None,
    scopes: list[str] | None = None,
    expires_minutes: int = 60,
) -> str:
    """Create a signed JWT access token for optional HTTP sessions."""
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "github_login": github_login,
        "scopes": scopes or ["read"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def verify_access_token(token: str, *, secret_key: str) -> AuthContext:
    """Verify a signed JWT token and return an AuthContext."""
    try:
        payload = jwt.decode(token, secret_key, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise AuthenticationError(f"Invalid or expired access token: {exc}") from exc

    subject = str(payload.get("sub", "")).strip()
    if not subject:
        raise AuthenticationError("Token missing subject claim")

    scopes = frozenset(str(s) for s in payload.get("scopes", ["read"]))
    return AuthContext(
        user_id=subject,
        github_login=payload.get("github_login"),
        scopes=scopes,
        is_authenticated=True,
    )


def verify_bearer_token(authorization_header: str | None, settings: Settings) -> AuthContext:
    """Authenticate an incoming HTTP request using API_AUTH_TOKEN or JWT_SECRET_KEY."""
    if not settings.api_auth_token and not settings.jwt_secret_key:
        if settings.app_env == "production":
            raise AuthenticationError(
                "Authentication is required in production. "
                "Configure API_AUTH_TOKEN or JWT_SECRET_KEY."
            )
        return AuthContext(user_id="local-dev", scopes=frozenset({"read", "write"}))

    if not authorization_header or not authorization_header.lower().startswith("bearer "):
        raise AuthenticationError("Missing or malformed Authorization Bearer header")

    token = authorization_header[7:].strip()
    if not token:
        raise AuthenticationError("Empty bearer token")

    if settings.api_auth_token and hmac.compare_digest(token, settings.api_auth_token):
        return AuthContext(user_id="api-client", scopes=frozenset({"read", "write"}))

    if settings.jwt_secret_key:
        return verify_access_token(token, secret_key=settings.jwt_secret_key)

    raise AuthenticationError("Invalid bearer token")
