"""MCP read-only resource templates exposing repository context safely."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from app.core.exceptions import DevOpsPilotError
from app.services.container import ServiceContainer


def _json_text(payload: object) -> str:
    return json.dumps(payload, indent=2, default=str)


def register_repository_resources(mcp: FastMCP, container: ServiceContainer) -> None:
    """Register read-only devopspilot:// MCP resources."""

    @mcp.resource(
        "devopspilot://repositories",
        name="repositories",
        description="List of accessible GitHub repositories.",
        mime_type="application/json",
    )
    async def repositories_resource() -> str:
        try:
            repos = await container.repository_service.list_repositories()
            return _json_text([r.model_dump(mode="json") for r in repos])
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}",
        name="repository_metadata",
        description="Metadata for a specific authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_metadata_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.get_repository_details(f"{owner}/{repo}")
            return _json_text(data)
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/structure",
        name="repository_structure",
        description="Bounded directory and file tree for an authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_structure_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.get_repository_structure(f"{owner}/{repo}")
            return _json_text(data.model_dump(mode="json"))
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/readme",
        name="repository_readme",
        description="README.md content for an authorized GitHub repository.",
        mime_type="text/markdown",
    )
    async def repository_readme_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.get_file_content(
                f"{owner}/{repo}", "README.md"
            )
            return data.content
        except DevOpsPilotError as exc:
            return f"Error ({exc.code}): {exc.message}"

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/branches",
        name="repository_branches",
        description="Branches for an authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_branches_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.list_branches(f"{owner}/{repo}")
            return _json_text(data)
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/commits",
        name="repository_commits",
        description="Recent commits for an authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_commits_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.get_commit_history(f"{owner}/{repo}")
            return _json_text(data)
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/issues",
        name="repository_issues",
        description="Open issues for an authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_issues_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.list_issues(f"{owner}/{repo}")
            return _json_text(data)
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})

    @mcp.resource(
        "devopspilot://repository/{owner}/{repo}/pull-requests",
        name="repository_pull_requests",
        description="Open pull requests for an authorized GitHub repository.",
        mime_type="application/json",
    )
    async def repository_prs_resource(owner: str, repo: str) -> str:
        try:
            data = await container.repository_service.list_pull_requests(f"{owner}/{repo}")
            return _json_text(data)
        except DevOpsPilotError as exc:
            return _json_text({"error": exc.code, "message": exc.message})
