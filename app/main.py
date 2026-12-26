"""FastAPI application entrypoint hosting supplementary management and health routes."""

from __future__ import annotations
from starlette.middleware.sessions import SessionMiddleware
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from app.api.routes import mcp_oauth
from app import __version__
from app.api.routes import auth, health, repositories
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.services.container import ServiceContainer, build_container


def create_app(
    settings: Settings | None = None,
    *,
    container: ServiceContainer | None = None,
    init_db: bool = True,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if getattr(app.state, "container", None) is None:
            app.state.container = container or build_container(cfg, init_db=init_db)
        yield

    app = FastAPI(
        title="DevOpsPilot Management API",
        description=(
            "Supplementary HTTP management API for DevOpsPilot MCP Server. "
            "The primary product interface is the MCP server (app.mcp_server.server)."
        ),
        version=__version__,
        lifespan=lifespan,
    )
    app.state.container = container
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(repositories.router)
    app.include_router(mcp_oauth.router)
    app.add_middleware(
    SessionMiddleware,
    secret_key=cfg.jwt_secret_key,
    same_site="lax",
    https_only=cfg.app_env == "production",
)
    return app


app = create_app(init_db=True)


def run() -> None:
    cfg = get_settings()
    uvicorn.run(
        "app.main:app",
        host=cfg.app_host,
        port=cfg.app_port,
        reload=cfg.app_env == "development",
    )


if __name__ == "__main__":
    run()
