from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.mcp_server.tools import run_tool_safely
from app.services.container import ServiceContainer


def register_code_analysis_tools(mcp: FastMCP, container: ServiceContainer) -> None:

    @mcp.tool(
        name="explain_file",
        description=(
            "Explain a source file's purpose, key symbols, dependencies, and related files using "
            "Tree-sitter parsing and indexed repository context when available."
        ),
    )
    async def explain_file(
        repository: str,
        path: str,
        ref: str | None = None,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="explain_file",
            repository=repository,
            fn=lambda user_container: user_container.code_analysis_service.explain_file(
                repository,
                path,
                ref=ref,
            ),
        )
