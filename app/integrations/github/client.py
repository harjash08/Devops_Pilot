"""Async HTTPX GitHub REST API client with retries, timeouts, and error mapping."""

from __future__ import annotations

from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.core.config import Settings
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ExternalServiceError,
    NotFoundError,
    RateLimitError,
)
from app.core.logging import get_logger

logger = get_logger(__name__)


class _TransientGitHubError(Exception):
    """Internal marker exception for retryable 5xx/network failures."""


class GitHubClient:
    """Thin async wrapper around the GitHub REST API v3."""

    def __init__(
        self,
        *,
        token: str,
        base_url: str = "https://api.github.com",
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._token = token
        self._base_url = base_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport

    @classmethod
    def from_settings(cls, settings: Settings) -> GitHubClient:
        return cls(
            token=settings.github_token,
            base_url=settings.github_api_base_url,
            timeout_seconds=settings.github_timeout_seconds,
        )

    def _headers(self, accept: str = "application/vnd.github+json") -> dict[str, str]:
        headers = {
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "DevOpsPilot-MCP/0.1.0",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _handle_error_response(self, response: httpx.Response, path: str) -> None:
        status = response.status_code
        message = ""
        try:
            data = response.json()
            message = str(data.get("message", ""))
        except Exception:
            message = response.text[:300]

        if status == 401:
            raise AuthenticationError(
                f"GitHub authentication failed for {path}: {message or 'invalid token'}"
            )
        if status == 403:
            remaining = response.headers.get("x-ratelimit-remaining")
            if remaining == "0":
                raise RateLimitError("GitHub API rate limit exceeded. Please retry later.")
            raise AuthorizationError(
                f"GitHub denied access to {path}: {message or 'insufficient permissions'}"
            )
        if status == 404:
            raise NotFoundError(f"GitHub resource not found: {path}")
        if status == 429:
            raise RateLimitError("GitHub API rate limit exceeded. Please retry later.")
        if status >= 500:
            raise _TransientGitHubError(f"GitHub server error {status} for {path}: {message}")
        raise ExternalServiceError(f"GitHub API error {status} for {path}: {message}")

    @retry(
        retry=retry_if_exception_type((_TransientGitHubError, httpx.TransportError)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4.0),
        reraise=True,
    )
    async def request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        accept: str = "application/vnd.github+json",
    ) -> Any:
        url = f"{self._base_url}/{path.lstrip('/')}"
        async with httpx.AsyncClient(
            timeout=self._timeout, transport=self._transport, follow_redirects=False
        ) as client:
            response = await client.request(
                method,
                url,
                headers=self._headers(accept=accept),
                params=params,
                json=json_body,
            )
        if response.status_code >= 400:
            self._handle_error_response(response, path)
        if response.status_code == 204:
            return None
        return response.json()

    @retry(
        retry=retry_if_exception_type((_TransientGitHubError, httpx.TransportError)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4.0),
        reraise=True,
    )
    async def request_bytes(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        max_bytes: int = 10_485_760,
        follow_redirects: bool = True,
    ) -> bytes:
        url = f"{self._base_url}/{path.lstrip('/')}"
        async with httpx.AsyncClient(
            timeout=self._timeout, transport=self._transport, follow_redirects=follow_redirects
        ) as client:
            response = await client.request(
                method,
                url,
                headers=self._headers(),
                params=params,
            )
        if response.status_code >= 400:
            self._handle_error_response(response, path)
        content = response.content
        if len(content) > max_bytes:
            raise ExternalServiceError(
                f"GitHub response exceeded allowed size limit ({max_bytes} bytes)."
            )
        return content

    async def get_authenticated_user(self) -> dict[str, Any]:
        return await self.request_json("GET", "/user")
