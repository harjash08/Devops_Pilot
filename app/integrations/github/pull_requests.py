"""GitHub pull request API wrapper."""

from __future__ import annotations

from typing import Any

from app.integrations.github.client import GitHubClient


class GitHubPullRequestsAPI:
    """Read-only PR metadata and changed-file diff retrieval."""

    def __init__(self, client: GitHubClient) -> None:
        self._client = client

    async def list_pull_requests(
        self, owner: str, repo: str, *, state: str = "open", per_page: int = 20
    ) -> list[dict[str, Any]]:
        data = await self._client.request_json(
            "GET",
            f"/repos/{owner}/{repo}/pulls",
            params={"state": state, "per_page": min(per_page, 100)},
        )
        return list(data) if isinstance(data, list) else []

    async def get_pull_request(self, owner: str, repo: str, pull_number: int) -> dict[str, Any]:
        return dict(
            await self._client.request_json("GET", f"/repos/{owner}/{repo}/pulls/{pull_number}")
        )

    async def get_pull_request_files(
        self, owner: str, repo: str, pull_number: int, *, per_page: int = 50
    ) -> list[dict[str, Any]]:
        data = await self._client.request_json(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{pull_number}/files",
            params={"per_page": min(per_page, 100)},
        )
        return list(data) if isinstance(data, list) else []
