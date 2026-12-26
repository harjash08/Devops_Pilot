"""Secret detection and redaction for logs, CI outputs, and LLM context."""

from __future__ import annotations

import re

# Ordered from more specific token prefixes to generic key=value assignments.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # GitHub tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_PAT]"),
    # Cloud & AI provider keys
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    # Authorization headers / Bearer tokens
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*basic\s+)[A-Za-z0-9+/]+=*"),
        r"\1[REDACTED_CREDENTIALS]",
    ),
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # URL embedded credentials (https://user:pass@host)
    (re.compile(r"(https?://)[^:@/\s]+:[^@/\s]+@"), r"\1[REDACTED]@"),
    # Generic secret-like assignments (TOKEN=..., password: "...", etc.)
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
            r"secret[_-]?key|private[_-]?key|github[_-]?token|password|passwd|pwd|"
            r"jwt[_-]?secret|encryption[_-]?key|database[_-]?url)\s*[:=]\s*['\"]?)"
            r"([^\s'\",;]{6,})"
        ),
        r"\1[REDACTED]",
    ),
]


def redact_secrets(text: str) -> str:
    """Replace recognized secret patterns with redaction placeholders."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def is_sensitive_filename(file_path: str) -> bool:
    """Return True if a repository path likely contains secrets or credentials."""
    normalized = file_path.replace("\\", "/").lower()
    filename = normalized.rsplit("/", 1)[-1]

    if filename == ".env.example" or filename.endswith(".env.example"):
        return False

    sensitive_names = {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".env.staging",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.json",
    }
    if filename in sensitive_names or filename.startswith(".env."):
        return True

    sensitive_suffixes = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks")
    return filename.endswith(sensitive_suffixes)
