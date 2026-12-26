from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.mcp_server.tools import run_tool_safely
from app.services.container import ServiceContainer


def register_code_search_tools(mcp: FastMCP, container: ServiceContainer) -> None:

    @mcp.tool(
        name="index_repository",
        description=(
            "Fetch an authorized GitHub repository, parse supported source files with Tree-sitter, "
            "generate embeddings, and persist commit-aware code chunks for hybrid search."
        ),
    )
    async def index_repository(
        repository: str,
        branch: str | None = None,
        max_files: int | None = None,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="index_repository",
            repository=repository,
            fn=lambda user_container: user_container.indexing_service.index_repository(
                repository,
                branch=branch,
                max_files=max_files,
            ),
        )

    @mcp.tool(
        name="search_code",
        description=(
            "Search an indexed repository using hybrid BM25 keyword and vector similarity search, "
            "returning ranked code chunks with file paths and line ranges."
        ),
    )
    async def search_code(
        repository: str,
        query: str,
        branch: str | None = None,
        limit: int = 8,
    ) -> dict[str, Any]:
        return await run_tool_safely(
            container,
            tool_name="search_code",
            repository=repository,
            fn=lambda user_container: user_container.rag_service.search_code(
                repository,
                query,
                branch=branch,
                limit=limit,
            ),
        )
