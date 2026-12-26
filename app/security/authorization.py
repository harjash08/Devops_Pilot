"""Repository- and action-level authorization enforcement."""

from __future__ import annotations

from app.core.config import Settings
from app.core.exceptions import AuthorizationError
from app.security.authentication import AuthContext
from app.security.redaction import is_sensitive_filename


class Authorizer:
    """Enforces least-privilege access checks on repositories, files, and write actions."""

    def __init__(self, settings: Settings) -> None:
        self._allowed_repos = settings.allowed_repo_set

    def check_repository_access(
        self,
        owner: str,
        repo: str,
        *,
        action: str = "read",
        auth: AuthContext | None = None,
    ) -> None:
        """Verify caller is authorized to perform `action` on `owner/repo`."""
        full_name = f"{owner}/{repo}".lower()

        if self._allowed_repos and full_name not in self._allowed_repos:
            raise AuthorizationError(
                f"Access denied: repository '{owner}/{repo}' is not in the configured allowlist.",
                details={"repository": f"{owner}/{repo}", "action": action},
            )

        if auth is not None:
            if not auth.is_authenticated:
                raise AuthorizationError("Authentication is required to access repositories.")
            required_scope = "write" if action == "write" else "read"
            if required_scope not in auth.scopes and "*" not in auth.scopes:
                raise AuthorizationError(
                    f"Insufficient scope: '{required_scope}' permission required for {action}.",
                    details={"required_scope": required_scope},
                )

    def check_file_access(self, file_path: str) -> None:
        """Block direct reads of sensitive credential files such as .env or private keys."""
        if is_sensitive_filename(file_path):
            raise AuthorizationError(
                f"Access to sensitive file '{file_path}' is blocked by security policy.",
                details={"file_path": file_path},
            )
