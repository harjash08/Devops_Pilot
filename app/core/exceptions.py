"""Domain exception hierarchy for predictable error handling across layers."""

from __future__ import annotations


class DevOpsPilotError(Exception):
    """Base error for all DevOpsPilot domain exceptions."""

    code: str = "devopspilot_error"
    status_code: int = 500

    def __init__(self, message: str, *, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.details = details or {}


class ConfigurationError(DevOpsPilotError):
    code = "configuration_error"
    status_code = 500


class AuthenticationError(DevOpsPilotError):
    code = "authentication_error"
    status_code = 401


class AuthorizationError(DevOpsPilotError):
    code = "authorization_error"
    status_code = 403


class NotFoundError(DevOpsPilotError):
    code = "not_found"
    status_code = 404


class ValidationError(DevOpsPilotError):
    code = "validation_error"
    status_code = 400


class ApprovalRequiredError(DevOpsPilotError):
    code = "approval_required"
    status_code = 409


class ExternalServiceError(DevOpsPilotError):
    code = "external_service_error"
    status_code = 502


class RateLimitError(DevOpsPilotError):
    code = "rate_limit_exceeded"
    status_code = 429


class RepositoryNotIndexedError(DevOpsPilotError):
    code = "repository_not_indexed"
    status_code = 404
