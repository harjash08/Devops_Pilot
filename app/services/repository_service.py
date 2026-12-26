"""Repository inspection service wrapping GitHub API with authorization and validation."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.integrations.github.pull_requests import GitHubPullRequestsAPI
from app.integrations.github.repositories import GitHubRepositoriesAPI
from app.schemas.repository import (
    FileContentResponse,
    RepositoryStructure,
    RepositorySummary,
    TreeEntry,
)
from app.security.authentication import AuthContext
from app.security.authorization import Authorizer
from app.security.redaction import redact_secrets
from app.security.validation import (
    parse_repo_full_name,
    validate_file_path,
    validate_git_ref,
)


class RepositoryService:
    """Authorized read access to GitHub repositories, trees, files, branches, and PRs."""

    def __init__(
        self,
        *,
        settings: Settings,
        repos_api: GitHubRepositoriesAPI,
        prs_api: GitHubPullRequestsAPI,
        authorizer: Authorizer,
    ) -> None:
        self._settings = settings
        self._repos = repos_api
        self._prs = prs_api
        self._authorizer = authorizer

    async def list_repositories(
        self,
        *,
        visibility: str = "all",
        per_page: int = 30,
        auth: AuthContext | None = None,  # noqa: ARG002
    ) -> list[RepositorySummary]:
        raw_repos = await self._repos.list_repositories(visibility=visibility, per_page=per_page)
        allowed = self._settings.allowed_repo_set
        results: list[RepositorySummary] = []
        for item in raw_repos:
            full_name = str(item.get("full_name", ""))
            if allowed and full_name.lower() not in allowed:
                continue
            owner_obj = item.get("owner") or {}
            owner = str(owner_obj.get("login", full_name.split("/")[0] if "/" in full_name else ""))
            results.append(
                RepositorySummary(
                    full_name=full_name,
                    owner=owner,
                    name=str(item.get("name", "")),
                    description=item.get("description"),
                    private=bool(item.get("private", False)),
                    default_branch=str(item.get("default_branch", "main")),
                    language=item.get("language"),
                    stargazers_count=int(item.get("stargazers_count", 0)),
                    open_issues_count=int(item.get("open_issues_count", 0)),
                    html_url=item.get("html_url"),
                    updated_at=item.get("updated_at"),
                )
            )
        return results

    async def get_repository_details(
        self, repository: str, *, auth: AuthContext | None = None
    ) -> dict[str, Any]:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        return await self._repos.get_repository(owner, repo)

    async def get_repository_structure(
        self,
        repository: str,
        *,
        branch: str | None = None,
        max_entries: int = 300,
        auth: AuthContext | None = None,
    ) -> RepositoryStructure:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        safe_branch = validate_git_ref(branch)

        meta = await self._repos.get_repository(owner, repo)
        target_branch = safe_branch or str(meta.get("default_branch", "main"))
        tree_data = await self._repos.get_tree(owner, repo, target_branch, recursive=True)

        excluded = self._settings.excluded_path_set
        entries: list[TreeEntry] = []
        raw_tree = tree_data.get("tree", [])
        for node in raw_tree:
            path = str(node.get("path", ""))
            if not path:
                continue
            parts = path.split("/")
            if any(part in excluded for part in parts):
                continue
            node_type = "tree" if node.get("type") == "tree" else "blob"
            entries.append(TreeEntry(path=path, type=node_type, size=node.get("size")))

        bounded_limit = max(1, min(max_entries, 2000))
        truncated = bool(tree_data.get("truncated", False)) or len(entries) > bounded_limit
        return RepositoryStructure(
            repository=f"{owner}/{repo}",
            branch=target_branch,
            commit_sha=tree_data.get("sha"),
            truncated=truncated,
            total_entries=len(entries),
            entries=entries[:bounded_limit],
        )

    async def get_file_content(
        self,
        repository: str,
        path: str,
        *,
        ref: str | None = None,
        auth: AuthContext | None = None,
    ) -> FileContentResponse:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        safe_path = validate_file_path(path)
        self._authorizer.check_file_access(safe_path)
        safe_ref = validate_git_ref(ref)

        target_ref = safe_ref
        if not target_ref:
            meta = await self._repos.get_repository(owner, repo)
            target_ref = str(meta.get("default_branch", "main"))

        data = await self._repos.get_file_content(
            owner,
            repo,
            safe_path,
            ref=target_ref,
            max_bytes=self._settings.index_max_file_size_bytes,
        )
        original = str(data["content"])
        sanitized = redact_secrets(original)
        return FileContentResponse(
            repository=f"{owner}/{repo}",
            path=str(data["path"]),
            ref=target_ref,
            size=int(data["size"]),
            sha=data.get("sha"),
            encoding=str(data.get("encoding", "utf-8")),
            redacted=sanitized != original,
            content=sanitized,
        )

    async def list_branches(
        self, repository: str, *, auth: AuthContext | None = None
    ) -> list[dict[str, Any]]:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        return await self._repos.list_branches(owner, repo)

    async def get_commit_history(
        self, repository: str, *, per_page: int = 20, auth: AuthContext | None = None
    ) -> list[dict[str, Any]]:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        return await self._repos.list_commits(owner, repo, per_page=per_page)

    async def list_issues(
        self, repository: str, *, state: str = "open", auth: AuthContext | None = None
    ) -> list[dict[str, Any]]:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        return await self._repos.list_issues(owner, repo, state=state)

    async def list_pull_requests(
        self, repository: str, *, state: str = "open", auth: AuthContext | None = None
    ) -> list[dict[str, Any]]:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        return await self._prs.list_pull_requests(owner, repo, state=state)
