"""Explicit approval gate for consequential GitHub write operations."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from app.core.exceptions import ApprovalRequiredError


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"


@dataclass
class ApprovalRecord:
    """Represents a proposed write operation awaiting explicit user confirmation."""

    id: str
    action: str
    repository: str
    summary: str
    payload: dict[str, Any]
    requested_by: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    decided_by: str | None = None
    decided_at: datetime | None = None


class ApprovalManager:
    """In-memory/pluggable approval gate; model requests alone never authorize writes."""

    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}

    def create_request(
        self,
        *,
        action: str,
        repository: str,
        summary: str,
        payload: dict[str, Any],
        requested_by: str = "mcp-client",
    ) -> ApprovalRecord:
        record = ApprovalRecord(
            id=str(uuid.uuid4()),
            action=action,
            repository=repository,
            summary=summary,
            payload=payload,
            requested_by=requested_by,
        )
        self._records[record.id] = record
        return record

    def approve(self, approval_id: str, *, decided_by: str) -> ApprovalRecord:
        record = self._records.get(approval_id)
        if record is None:
            raise ApprovalRequiredError(f"Approval request '{approval_id}' not found.")
        record.status = ApprovalStatus.APPROVED
        record.decided_by = decided_by
        record.decided_at = datetime.now(UTC)
        return record

    def reject(self, approval_id: str, *, decided_by: str) -> ApprovalRecord:
        record = self._records.get(approval_id)
        if record is None:
            raise ApprovalRequiredError(f"Approval request '{approval_id}' not found.")
        record.status = ApprovalStatus.REJECTED
        record.decided_by = decided_by
        record.decided_at = datetime.now(UTC)
        return record

    def require_approved(self, approval_id: str | None, *, action: str, repository: str) -> None:
        """Raise ApprovalRequiredError unless a matching approved record exists."""
        if not approval_id:
            raise ApprovalRequiredError(
                f"Explicit user approval is required before executing '{action}' on '{repository}'."
            )
        record = self._records.get(approval_id)
        if record is None or record.status != ApprovalStatus.APPROVED:
            raise ApprovalRequiredError(
                f"Approval request '{approval_id}' is not approved for '{action}'."
            )
        if record.action != action or record.repository.lower() != repository.lower():
            raise ApprovalRequiredError(
                f"Approval request '{approval_id}' does not match '{action}' on '{repository}'."
            )
