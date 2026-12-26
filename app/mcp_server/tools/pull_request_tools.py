from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.mcp_server.tools import run_tool_safely
from app.services.container import ServiceContainer


def register_pull_request_tools(mcp: FastMCP, container: ServiceContainer) -> None:

    @mcp.tool(
        name="review_pull_request",
        description=(
            "Perform a read-only structured review of a GitHub pull request, combining static "
            "security/hygiene checks with LLM analysis. Clearly separates static findings from "
            "LLM hypotheses and never posts comments automatically."
        ),
    )
    async def review_pull_request(
        repository: str,
        pull_number: int,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="review_pull_request",
            repository=repository,
            fn=lambda user_container: user_container.code_review_service.review_pull_request(
                repository,
                pull_number,
            ),
        )
