"""Security tests covering secret redaction, validation, SSRF, auth, encryption, and approvals."""

from __future__ import annotations

import pytest

from app.core.config import Settings
from app.core.exceptions import (
    ApprovalRequiredError,
    AuthenticationError,
    AuthorizationError,
    ValidationError,
)
from app.security.approvals import ApprovalManager
from app.security.authentication import AuthContext, create_access_token, verify_access_token
from app.security.authorization import Authorizer
from app.security.encryption import SecretEncryptor
from app.security.redaction import is_sensitive_filename, redact_secrets
from app.security.validation import (
    parse_repo_full_name,
    validate_external_url,
    validate_file_path,
    validate_git_ref,
)


def test_redact_secrets_masks_known_patterns() -> None:
    sample = (
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop "
        "GOOGLE=AIzaSyDummySecretValueForTesting123456 "
        "password='supersecretpassword' "
        "https://alice:mypassword@example.com/repo.git"
    )
    redacted = redact_secrets(sample)
    assert "ghp_1234567890" not in redacted
    assert "AIzaSyDummySecretValue" not in redacted
    assert "supersecretpassword" not in redacted
    assert "mypassword" not in redacted
    assert "[REDACTED" in redacted


def test_sensitive_filenames_blocked_but_env_example_allowed() -> None:
    assert is_sensitive_filename(".env") is True
    assert is_sensitive_filename("config/.env.production") is True
    assert is_sensitive_filename("keys/id_rsa") is True
    assert is_sensitive_filename("certs/server.pem") is True
    assert is_sensitive_filename(".env.example") is False
    assert is_sensitive_filename("app/main.py") is False


@pytest.mark.parametrize(
    "bad_path",
    ["../secret", "a/../../etc/passwd", "/etc/passwd", "C:/Windows/System32", "foo\x00bar", ""],
)
def test_validate_file_path_rejects_traversal(bad_path: str) -> None:
    with pytest.raises(ValidationError):
        validate_file_path(bad_path)


def test_validate_repo_and_git_ref() -> None:
    assert parse_repo_full_name("acme/demo-app") == ("acme", "demo-app")
    with pytest.raises(ValidationError):
        parse_repo_full_name("not-a-valid-repo")
    assert validate_git_ref("feature/auth-v2") == "feature/auth-v2"
    with pytest.raises(ValidationError):
        validate_git_ref("main..evil")


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "http://127.0.0.1:8080/internal",
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://10.0.0.1/admin",
    ],
)
def test_validate_external_url_blocks_ssrf(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        validate_external_url(bad_url)


def test_encryption_round_trip() -> None:
    key = SecretEncryptor.generate_key()
    encryptor = SecretEncryptor(key)
    encrypted = encryptor.encrypt("oauth-access-token")
    assert encrypted != "oauth-access-token"
    assert encryptor.decrypt(encrypted) == "oauth-access-token"


def test_jwt_create_and_verify() -> None:
    secret = "test-jwt-secret-key-at-least-32-bytes"
    token = create_access_token(
        subject="user-1", secret_key=secret, github_login="alice", scopes=["read"]
    )
    ctx = verify_access_token(token, secret_key=secret)
    assert ctx.user_id == "user-1"
    assert ctx.github_login == "alice"
    with pytest.raises(AuthenticationError):
        verify_access_token("bad.token.here", secret_key=secret)


def test_authorizer_enforces_allowlist_and_scopes() -> None:
    settings = Settings(app_env="test", github_allowed_repos="acme/demo-app")
    authz = Authorizer(settings)
    read_ctx = AuthContext(user_id="u1", scopes=frozenset({"read"}))

    authz.check_repository_access("acme", "demo-app", action="read", auth=read_ctx)
    with pytest.raises(AuthorizationError):
        authz.check_repository_access("other", "repo", action="read", auth=read_ctx)
    with pytest.raises(AuthorizationError):
        authz.check_repository_access("acme", "demo-app", action="write", auth=read_ctx)
    with pytest.raises(AuthorizationError):
        authz.check_file_access(".env")


def test_approval_manager_blocks_unapproved_writes() -> None:
    mgr = ApprovalManager()
    with pytest.raises(ApprovalRequiredError):
        mgr.require_approved(None, action="create_issue", repository="acme/demo-app")

    req = mgr.create_request(
        action="create_issue",
        repository="acme/demo-app",
        summary="Open bug issue",
        payload={"title": "Bug"},
    )
    with pytest.raises(ApprovalRequiredError):
        mgr.require_approved(req.id, action="create_issue", repository="acme/demo-app")

    mgr.approve(req.id, decided_by="alice")
    mgr.require_approved(req.id, action="create_issue", repository="acme/demo-app")
