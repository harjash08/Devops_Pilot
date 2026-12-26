"""Shared pytest fixtures for DevOpsPilot unit, MCP, and security tests."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from typing import Any

import httpx
import pytest

from app.core.config import Settings
from app.database.session import DatabaseManager
from app.integrations.github.client import GitHubClient
from app.integrations.llm.factory import DeterministicMockProvider
from app.services.container import ServiceContainer, build_container


def _make_log_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


SAMPLE_PY_FILE = '''"""Authentication utilities."""

import jwt


def verify_user_token(token: str, secret: str) -> dict:
    """Decode and verify a JWT token."""
    return jwt.decode(token, secret, algorithms=["HS256"])


class TokenManager:
    """Issues and refreshes access tokens."""

    def __init__(self, secret: str) -> None:
        self.secret = secret

    def issue(self, user_id: str) -> str:
        return jwt.encode({"sub": user_id}, self.secret, algorithm="HS256")
'''

SAMPLE_MAIN_FILE = """from auth import TokenManager, verify_user_token


def handle_login(user_id: str, secret: str) -> dict:
    manager = TokenManager(secret)
    token = manager.issue(user_id)
    return verify_user_token(token, secret)
"""


def build_mock_github_transport() -> httpx.MockTransport:
    """Deterministic MockTransport simulating the GitHub REST API."""

    log_zip = _make_log_zip(
        {
            "test/1_run-pytest.txt": (
                "2026-12-23T09:00:00Z Running pytest...\n"
                "2026-12-23T09:00:01Z GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop\n"
                "2026-12-23T09:00:02Z AssertionError: expected 200 but got 500\n"
                "2026-12-23T09:00:03Z ##[error]Process completed with exit code 1.\n"
            )
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path

        if path == "/user/repos":
            return httpx.Response(
                200,
                json=[
                    {
                        "full_name": "acme/demo-app",
                        "owner": {"login": "acme"},
                        "name": "demo-app",
                        "description": "Sample FastAPI service",
                        "private": True,
                        "default_branch": "main",
                        "language": "Python",
                        "stargazers_count": 12,
                        "open_issues_count": 2,
                        "html_url": "https://github.com/acme/demo-app",
                    },
                    {
                        "full_name": "other/blocked-repo",
                        "owner": {"login": "other"},
                        "name": "blocked-repo",
                        "private": True,
                        "default_branch": "main",
                    },
                ],
            )

        if path == "/repos/acme/demo-app":
            return httpx.Response(
                200,
                json={
                    "full_name": "acme/demo-app",
                    "owner": {"login": "acme"},
                    "name": "demo-app",
                    "default_branch": "main",
                    "private": True,
                    "language": "Python",
                    "description": "Sample FastAPI service",
                },
            )

        if path == "/repos/acme/demo-app/branches/main":
            return httpx.Response(200, json={"name": "main", "commit": {"sha": "abc123def456"}})

        if path == "/repos/acme/demo-app/branches":
            return httpx.Response(200, json=[{"name": "main", "commit": {"sha": "abc123def456"}}])

        if path.startswith("/repos/acme/demo-app/git/trees/"):
            return httpx.Response(
                200,
                json={
                    "sha": "tree-sha-1",
                    "truncated": False,
                    "tree": [
                        {"path": "README.md", "type": "blob", "size": 42},
                        {"path": "auth.py", "type": "blob", "size": len(SAMPLE_PY_FILE)},
                        {"path": "main.py", "type": "blob", "size": len(SAMPLE_MAIN_FILE)},
                        {"path": ".env", "type": "blob", "size": 50},
                        {"path": "node_modules/pkg/index.js", "type": "blob", "size": 100},
                    ],
                },
            )

        if path == "/repos/acme/demo-app/contents/auth.py":
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "path": "auth.py",
                    "sha": "sha-auth",
                    "size": len(SAMPLE_PY_FILE),
                    "encoding": "base64",
                    "content": base64.b64encode(SAMPLE_PY_FILE.encode()).decode(),
                },
            )

        if path == "/repos/acme/demo-app/contents/main.py":
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "path": "main.py",
                    "sha": "sha-main",
                    "size": len(SAMPLE_MAIN_FILE),
                    "encoding": "base64",
                    "content": base64.b64encode(SAMPLE_MAIN_FILE.encode()).decode(),
                },
            )

        if path == "/repos/acme/demo-app/contents/README.md":
            readme = "# Demo App\nAPI_KEY=AIzaSyDummySecretValueForTesting123456\n"
            return httpx.Response(
                200,
                json={
                    "type": "file",
                    "path": "README.md",
                    "sha": "sha-readme",
                    "size": len(readme),
                    "encoding": "base64",
                    "content": base64.b64encode(readme.encode()).decode(),
                },
            )

        if path == "/repos/acme/demo-app/commits":
            return httpx.Response(
                200,
                json=[{"sha": "abc123", "commit": {"message": "Add auth helper"}}],
            )

        if path == "/repos/acme/demo-app/issues":
            return httpx.Response(
                200,
                json=[{"number": 1, "title": "Add rate limiting"}],
            )

        if path == "/repos/acme/demo-app/pulls":
            return httpx.Response(
                200,
                json=[{"number": 7, "title": "Update auth flow", "state": "open"}],
            )

        if path == "/repos/acme/demo-app/pulls/7":
            return httpx.Response(
                200,
                json={
                    "number": 7,
                    "title": "Update auth flow",
                    "state": "open",
                    "user": {"login": "alice"},
                    "body": "Refactors token validation.",
                },
            )

        if path == "/repos/acme/demo-app/pulls/7/files":
            return httpx.Response(
                200,
                json=[
                    {
                        "filename": "handler.py",
                        "status": "modified",
                        "additions": 3,
                        "deletions": 1,
                        "patch": (
                            "@@ -1,2 +1,4 @@\n"
                            "+import subprocess\n"
                            "+subprocess.run(cmd, shell=True)\n"
                            "+breakpoint()\n"
                        ),
                    }
                ],
            )

        if path == "/repos/acme/demo-app/actions/runs/42":
            return httpx.Response(
                200,
                json={
                    "id": 42,
                    "name": "CI",
                    "conclusion": "failure",
                    "head_branch": "main",
                    "head_sha": "abc123def456",
                },
            )

        if path == "/repos/acme/demo-app/actions/runs/42/jobs":
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "name": "test",
                            "conclusion": "failure",
                            "steps": [
                                {"name": "Checkout", "conclusion": "success"},
                                {"name": "Run pytest", "conclusion": "failure"},
                            ],
                        }
                    ]
                },
            )

        if path == "/repos/acme/demo-app/actions/runs/42/logs":
            return httpx.Response(
                200,
                content=log_zip,
                headers={"Content-Type": "application/zip"},
            )

        return httpx.Response(404, json={"message": f"Mock route not found: {path}"})

    return httpx.MockTransport(handler)


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        app_env="test",
        database_url="sqlite:///:memory:",
        github_token="ghp_test_token_placeholder",
        github_allowed_repos="acme/demo-app",
        default_llm_provider="mock",
        allow_mock_llm=True,
        embedding_dimension=64,
    )


@pytest.fixture
def container(test_settings: Settings) -> ServiceContainer:
    db = DatabaseManager(test_settings.database_url)
    db.init_schema()
    gh = GitHubClient(
        token=test_settings.github_token,
        transport=build_mock_github_transport(),
    )
    return build_container(
        test_settings,
        github_client=gh,
        llm_provider=DeterministicMockProvider(),
        db=db,
        init_db=False,
    )


def parse_tool_result(result: Any) -> dict[str, Any]:
    """Extract JSON payload from FastMCP call_tool return value."""
    if isinstance(result, tuple):
        # FastMCP may return (content_list, structured_dict)
        return (
            result[1]
            if len(result) > 1 and isinstance(result[1], dict)
            else json.loads(result[0][0].text)
        )
    if isinstance(result, dict):
        return result
    if isinstance(result, list) and result:
        return json.loads(result[0].text)
    raise AssertionError(f"Unexpected tool result format: {type(result)!r}")
