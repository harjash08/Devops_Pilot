from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.mcp_server.tools import run_tool_safely
from app.services.container import ServiceContainer


def register_ci_cd_tools(mcp: FastMCP, container: ServiceContainer) -> None:

    @mcp.tool(
        name="analyze_ci_failure",
        description=(
            "Analyze a failed GitHub Actions workflow run using job metadata and secret-redacted "
            "log excerpts to identify the likely root cause and suggested fixes."
        ),
    )
    async def analyze_ci_failure(
        repository: str,
        run_id: int,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="analyze_ci_failure",
            repository=repository,
            fn=lambda user_container: user_container.ci_service.analyze_ci_failure(
                repository,
                run_id,
            ),
        )
