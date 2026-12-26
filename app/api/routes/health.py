"""Health and readiness probe endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from app import __version__
from app.api.dependencies import get_container
from app.services.container import ServiceContainer

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict[str, str]:
    """Liveness endpoint indicating the API process is up."""
    return {"status": "ok", "service": "DevOpsPilot", "version": __version__}


@router.get("/ready")
async def ready(
    response: Response,
    container: ServiceContainer = Depends(get_container),  # noqa: B008
) -> dict[str, object]:
    """Readiness probe checking database connectivity."""
    db_ok = container.db.health_check()
    if not db_ok:
        response.status_code = 503
    return {
        "status": "ready" if db_ok else "degraded",
        "database": "ok" if db_ok else "unreachable",
        "llm_provider": container.llm_provider.provider_name,
    }
