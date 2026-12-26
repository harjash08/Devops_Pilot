from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.mcp_server.tools import run_tool_safely
from app.services.container import ServiceContainer


def register_repository_tools(mcp: FastMCP, container: ServiceContainer) -> None:

    @mcp.tool(
        name="list_repositories",
        description="List GitHub repositories accessible to the authenticated identity.",
    )
    async def list_repositories(
        visibility: str = "all",
        per_page: int = 30,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="list_repositories",
            repository=None,
            fn=lambda user_container: user_container.repository_service.list_repositories(
                visibility=visibility,
                per_page=per_page,
            ),
        )

    @mcp.tool(
        name="get_repository_structure",
        description=(
            "Retrieve a bounded directory and file tree for an authorized GitHub repository "
            "(formatted as 'owner/repo')."
        ),
    )
    async def get_repository_structure(
        repository: str,
        branch: str | None = None,
        max_entries: int = 300,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="get_repository_structure",
            repository=repository,
            fn=lambda user_container: user_container.repository_service.get_repository_structure(
                repository,
                branch=branch,
                max_entries=max_entries,
            ),
        )

    @mcp.tool(
        name="get_file_content",
        description=(
            "Retrieve UTF-8 content of a permitted file inside an authorized GitHub repository. "
            "Sensitive files (.env, private keys) are blocked and detected secrets are redacted."
        ),
    )
    async def get_file_content(
        repository: str,
        path: str,
        ref: str | None = None,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="get_file_content",
            repository=repository,
            fn=lambda user_container: user_container.repository_service.get_file_content(
                repository,
                path,
                ref=ref,
            ),
        )
