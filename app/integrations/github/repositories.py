"""GitHub repository, tree, branch, commit, and file operations."""

from __future__ import annotations

import base64
from typing import Any

from app.core.exceptions import ExternalServiceError, ValidationError
from app.integrations.github.client import GitHubClient


class GitHubRepositoriesAPI:
    """Typed operations for GitHub repository endpoints."""

    def __init__(self, client: GitHubClient) -> None:
        self._client = client

    async def list_repositories(
        self,
        *,
        visibility: str = "all",
        sort: str = "updated",
        per_page: int = 30,
        page: int = 1,
    ) -> list[dict[str, Any]]:
        params = {
            "visibility": visibility,
            "sort": sort,
            "per_page": max(1, min(per_page, 100)),
            "page": max(1, page),
        }
        data = await self._client.request_json("GET", "/user/repos", params=params)
        return list(data) if isinstance(data, list) else []

    async def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        data = await self._client.request_json("GET", f"/repos/{owner}/{repo}")
        return dict(data)

    async def list_branches(
        self, owner: str, repo: str, *, per_page: int = 30
    ) -> list[dict[str, Any]]:
        data = await self._client.request_json(
            "GET", f"/repos/{owner}/{repo}/branches", params={"per_page": min(per_page, 100)}
        )
        return list(data) if isinstance(data, list) else []

    async def get_branch(self, owner: str, repo: str, branch: str) -> dict[str, Any]:
        return dict(
            await self._client.request_json("GET", f"/repos/{owner}/{repo}/branches/{branch}")
        )

    async def get_tree(
        self, owner: str, repo: str, ref: str, *, recursive: bool = True
    ) -> dict[str, Any]:
        params = {"recursive": "1"} if recursive else None
        return dict(
            await self._client.request_json(
                "GET", f"/repos/{owner}/{repo}/git/trees/{ref}", params=params
            )
        )

    async def get_file_content(
        self, owner: str, repo: str, path: str, *, ref: str | None = None, max_bytes: int = 524_288
    ) -> dict[str, Any]:
        params = {"ref": ref} if ref else None
        data = await self._client.request_json(
            "GET", f"/repos/{owner}/{repo}/contents/{path}", params=params
        )
        if not isinstance(data, dict) or data.get("type") != "file":
            raise ValidationError(f"Path '{path}' does not refer to a regular file.")

        size = int(data.get("size", 0))
        if size > max_bytes:
            raise ValidationError(
                f"File '{path}' is {size} bytes, exceeding the {max_bytes}-byte read limit."
            )

        encoded = data.get("content", "")
        encoding = data.get("encoding", "base64")
        if encoding == "base64" and encoded:
            raw = base64.b64decode(encoded)
            if b"\x00" in raw[:4096]:
                raise ValidationError(
                    f"File '{path}' appears to be binary and cannot be read as text."
                )
            decoded = raw.decode("utf-8", errors="replace")
        elif isinstance(encoded, str):
            decoded = encoded
        else:
            raise ExternalServiceError(f"Unsupported GitHub content encoding: {encoding!r}")

        return {
            "path": data.get("path", path),
            "sha": data.get("sha"),
            "size": size,
            "content": decoded,
            "encoding": "utf-8",
        }

    async def list_commits(
        self, owner: str, repo: str, *, sha: str | None = None, per_page: int = 20
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": min(per_page, 100)}
        if sha:
            params["sha"] = sha
        data = await self._client.request_json(
            "GET", f"/repos/{owner}/{repo}/commits", params=params
        )
        return list(data) if isinstance(data, list) else []

    async def list_issues(
        self, owner: str, repo: str, *, state: str = "open", per_page: int = 20
    ) -> list[dict[str, Any]]:
        data = await self._client.request_json(
            "GET",
            f"/repos/{owner}/{repo}/issues",
            params={"state": state, "per_page": min(per_page, 100)},
        )
        if not isinstance(data, list):
            return []
        return [item for item in data if "pull_request" not in item]
