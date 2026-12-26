"""Input validation helpers preventing path traversal, injection, and SSRF."""

from __future__ import annotations

import ipaddress
import re
from pathlib import PurePosixPath
from urllib.parse import urlparse

from app.core.exceptions import ValidationError

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")
_BLOCKED_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})


def validate_repo_identifier(owner: str, repo: str) -> tuple[str, str]:
    """Validate GitHub owner and repository names."""
    owner = owner.strip()
    repo = repo.strip()
    if not _OWNER_RE.match(owner):
        raise ValidationError(f"Invalid repository owner name: {owner!r}")
    if not _REPO_RE.match(repo) or repo in {".", ".."}:
        raise ValidationError(f"Invalid repository name: {repo!r}")
    return owner, repo


def parse_repo_full_name(full_name: str) -> tuple[str, str]:
    """Split and validate an 'owner/repo' string."""
    parts = full_name.strip().split("/")
    if len(parts) != 2:
        raise ValidationError(f"Repository must be formatted as 'owner/repo', got {full_name!r}")
    return validate_repo_identifier(parts[0], parts[1])


def validate_file_path(path: str) -> str:
    """Normalize and reject path traversal, absolute paths, or null bytes."""
    if "\x00" in path:
        raise ValidationError("File path contains invalid null byte")

    cleaned = path.replace("\\", "/").strip()
    if not cleaned:
        raise ValidationError("File path cannot be empty")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:/", cleaned):
        raise ValidationError(f"Absolute paths are not allowed: {path!r}")

    posix = PurePosixPath(cleaned)
    if ".." in posix.parts:
        raise ValidationError(f"Path traversal is not allowed: {path!r}")

    normalized = str(posix)
    if normalized in {"", "."}:
        raise ValidationError("File path must reference a file")
    return normalized


def validate_git_ref(ref: str | None) -> str | None:
    """Validate optional branch, tag, or commit SHA reference."""
    if ref is None or ref.strip() == "":
        return None
    cleaned = ref.strip()
    if ".." in cleaned or cleaned.startswith("-") or not _REF_RE.match(cleaned):
        raise ValidationError(f"Invalid git reference: {ref!r}")
    return cleaned


def validate_external_url(url: str, *, allowed_hosts: set[str] | None = None) -> str:
    """Guard against SSRF by validating URL scheme, host, and private IP targets."""
    parsed = urlparse(url)
    if parsed.scheme not in {"https", "http"}:
        raise ValidationError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValidationError("URL must contain a hostname")

    host = parsed.hostname.lower()
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValidationError(f"Access to metadata host {host!r} is forbidden")

    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        raise ValidationError(f"Host {host!r} is not in the allowed host list")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    ):
        raise ValidationError(f"Access to non-public IP address {host!r} is forbidden")

    return url


def sanitize_untrusted_text(text: str, *, max_chars: int = 100_000) -> str:
    """Bound untrusted repository/log content size before sending to an LLM."""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n\n... [TRUNCATED: exceeded {max_chars} characters]"
