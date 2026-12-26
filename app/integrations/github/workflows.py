"""GitHub Actions workflow runs, jobs, and bounded log extraction."""

from __future__ import annotations

import io
import zipfile
from typing import Any

from app.core.exceptions import ExternalServiceError
from app.integrations.github.client import GitHubClient


class GitHubWorkflowsAPI:
    """Read-only GitHub Actions workflow diagnosis endpoints."""

    def __init__(self, client: GitHubClient) -> None:
        self._client = client

    async def list_workflow_runs(
        self,
        owner: str,
        repo: str,
        *,
        status: str | None = None,
        per_page: int = 20,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": min(per_page, 100)}
        if status:
            params["status"] = status
        data = await self._client.request_json(
            "GET", f"/repos/{owner}/{repo}/actions/runs", params=params
        )
        runs = data.get("workflow_runs", []) if isinstance(data, dict) else []
        return list(runs)

    async def get_workflow_run(self, owner: str, repo: str, run_id: int) -> dict[str, Any]:
        return dict(
            await self._client.request_json("GET", f"/repos/{owner}/{repo}/actions/runs/{run_id}")
        )

    async def get_workflow_run_jobs(
        self, owner: str, repo: str, run_id: int
    ) -> list[dict[str, Any]]:
        data = await self._client.request_json(
            "GET", f"/repos/{owner}/{repo}/actions/runs/{run_id}/jobs"
        )
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        return list(jobs)

    async def get_workflow_run_logs(
        self,
        owner: str,
        repo: str,
        run_id: int,
        *,
        max_archive_bytes: int = 10_485_760,
        max_uncompressed_bytes: int = 20_971_520,
        max_output_chars: int = 40_000,
    ) -> dict[str, str]:
        """Download and safely extract workflow log text with zip-bomb protections."""
        raw_bytes = await self._client.request_bytes(
            "GET",
            f"/repos/{owner}/{repo}/actions/runs/{run_id}/logs",
            max_bytes=max_archive_bytes,
            follow_redirects=True,
        )
        if not raw_bytes:
            return {}

        # Plain-text fallback in case a proxy or mock returns log text directly.
        if not raw_bytes.startswith(b"PK"):
            return {"workflow.log": raw_bytes.decode("utf-8", errors="replace")[:max_output_chars]}

        extracted: dict[str, str] = {}
        total_uncompressed = 0
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    total_uncompressed += info.file_size
                    if total_uncompressed > max_uncompressed_bytes:
                        raise ExternalServiceError(
                            "Workflow log archive exceeded safe uncompressed size limit."
                        )
                    content = archive.read(info.filename).decode("utf-8", errors="replace")
                    extracted[info.filename] = content[-max_output_chars:]
        except zipfile.BadZipFile as exc:
            raise ExternalServiceError(f"Malformed workflow log archive: {exc}") from exc

        return extracted
