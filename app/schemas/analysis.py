"""Schemas for code explanation, pull request review, and CI/CD diagnosis."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingSource = Literal["static_analysis", "llm_hypothesis", "combined"]


class ReviewFinding(BaseModel):
    title: str
    severity: Severity
    source: FindingSource
    category: str
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    explanation: str
    evidence: str | None = None
    suggested_fix: str | None = None
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)


class FileExplanation(BaseModel):
    repository: str
    path: str
    ref: str
    summary: str
    language: str | None = None
    key_symbols: list[str] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)
    related_files: list[str] = Field(default_factory=list)
    notable_observations: list[str] = Field(default_factory=list)
    provider: str
    model: str


class PullRequestReviewResult(BaseModel):
    repository: str
    pull_number: int
    title: str
    author: str | None = None
    state: str
    summary: str
    risk_level: Severity
    files_reviewed: int
    findings: list[ReviewFinding] = Field(default_factory=list)
    static_findings_count: int = 0
    llm_findings_count: int = 0
    provider: str
    model: str
    approval_note: str = (
        "This review is read-only. Posting comments to GitHub requires explicit user approval."
    )


class CIFailureAnalysis(BaseModel):
    repository: str
    run_id: int
    workflow_name: str | None = None
    conclusion: str | None = None
    head_branch: str | None = None
    head_sha: str | None = None
    failed_jobs: list[str] = Field(default_factory=list)
    failed_steps: list[str] = Field(default_factory=list)
    root_cause_summary: str
    evidence_excerpts: list[str] = Field(default_factory=list)
    suggested_fixes: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    provider: str
    model: str
    secrets_redacted: bool = True
