"""Structured logging configured to write exclusively to stderr.

Writing logs to stderr keeps stdout strictly reserved for MCP STDIO protocol messages.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog

from app.security.redaction import redact_secrets


def _redact_processor(
    _logger: Any, _method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Scrub secrets from all structured log event values before emission."""
    cleaned: dict[str, Any] = {}
    for key, value in event_dict.items():
        lower_key = key.lower()
        if any(
            sensitive in lower_key
            for sensitive in ("token", "secret", "password", "api_key", "authorization", "cookie")
        ):
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, str):
            cleaned[key] = redact_secrets(value)
        else:
            cleaned[key] = value
    return cleaned


def configure_logging(log_level: str = "INFO") -> None:
    """Configure stdlib + structlog to output JSON-friendly structured logs to stderr."""
    level = getattr(logging, log_level.upper(), logging.INFO)

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stderr,
        level=level,
        force=True,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_processor,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Return a bound structlog logger."""
    return structlog.get_logger(name)
