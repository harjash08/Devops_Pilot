"""Shared MCP tool execution helper with per-user GitHub authentication."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from pydantic import BaseModel
from sqlalchemy import desc, select

from app.core.exceptions import AuthenticationError, DevOpsPilotError
from app.core.logging import get_logger
from app.database.models import GitHubAccount, OAuthCredential
from app.database.repositories import RepositoryStore
from app.integrations.github.client import GitHubClient
from app.security.encryption import SecretEncryptor
from app.security.redaction import redact_secrets
from app.services.container import ServiceContainer, build_container

logger = get_logger(__name__)


def _serialize(result: Any) -> Any:
    if isinstance(result, BaseModel):
        return result.model_dump(mode="json")

    if isinstance(result, list):
        return [_serialize(item) for item in result]

    if isinstance(result, dict):
        return {key: _serialize(value) for key, value in result.items()}

    return result


def _build_user_container(
    container: ServiceContainer,
    user_id: str,
) -> ServiceContainer:
    """Build services using the authenticated user's GitHub credential."""

    return container.for_user(user_id)


async def run_tool_safely[T](
    container: ServiceContainer,
    *,
    tool_name: str,
    repository: str | None,
    fn: Callable[[ServiceContainer], Awaitable[T]],
) -> dict[str, Any]:
    """Execute a tool using the authenticated user's GitHub account."""

    started = time.perf_counter()
    status = "ok"
    error_code: str | None = None
    actor_id = "unknown"

    try:
        access_token = get_access_token()

        if access_token is None or not access_token.subject:
            raise AuthenticationError(
                "Authentication required. Connect using your DevOpsPilot account."
            )

        actor_id = access_token.subject

        user_container = _build_user_container(container, actor_id)

        output = await fn(user_container)

        return {"ok": True, "data": _serialize(output)}

    except DevOpsPilotError as exc:
        status = "error"
        error_code = exc.code

        logger.warning(
            "mcp_tool_domain_error",
            tool=tool_name,
            actor_id=actor_id,
            repository=repository,
            code=exc.code,
            message=exc.message,
        )

        return {
            "ok": False,
            "error": {
                "code": exc.code,
                "message": redact_secrets(exc.message),
                "details": exc.details,
            },
        }

    except Exception as exc:
        status = "error"
        error_code = "internal_error"

        logger.exception(
            "mcp_tool_unexpected_error",
            tool=tool_name,
            actor_id=actor_id,
            repository=repository,
        )

        return {
            "ok": False,
            "error": {
                "code": "internal_error",
                "message": redact_secrets(
                    f"Unexpected error running '{tool_name}': {type(exc).__name__}"
                ),
            },
        }

    finally:
        duration_ms = int((time.perf_counter() - started) * 1000)

        try:
            with container.db.session() as session:
                RepositoryStore(session).log_tool_execution(
                    tool_name=tool_name,
                    actor_id=actor_id,
                    repository=repository,
                    status=status,
                    duration_ms=duration_ms,
                    error_code=error_code,
                )
        except Exception:
            logger.debug("tool_execution_log_write_failed", tool=tool_name)
