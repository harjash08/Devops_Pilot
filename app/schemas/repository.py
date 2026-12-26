"""Schemas for repository metadata, structure, files, and indexing."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class RepositorySummary(BaseModel):
    full_name: str
    owner: str
    name: str
    description: str | None = None
    private: bool = False
    default_branch: str = "main"
    language: str | None = None
    stargazers_count: int = 0
    open_issues_count: int = 0
    html_url: str | None = None
    updated_at: str | None = None


class TreeEntry(BaseModel):
    path: str
    type: Literal["blob", "tree"]
    size: int | None = None


class RepositoryStructure(BaseModel):
    repository: str
    branch: str
    commit_sha: str | None = None
    truncated: bool = False
    total_entries: int
    entries: list[TreeEntry]


class FileContentResponse(BaseModel):
    repository: str
    path: str
    ref: str
    size: int
    sha: str | None = None
    encoding: str = "utf-8"
    redacted: bool = False
    content: str


class IndexRepositoryResult(BaseModel):
    repository: str
    branch: str
    commit_sha: str
    job_id: str
    status: Literal["completed", "partial", "failed"]
    files_discovered: int
    files_indexed: int
    files_skipped: int
    chunks_created: int
    embedding_model: str
    errors: list[str] = Field(default_factory=list)
    completed_at: datetime


class CodeSearchResult(BaseModel):
    file_path: str
    language: str | None = None
    symbol_name: str | None = None
    symbol_type: str | None = None
    start_line: int
    end_line: int
    score: float
    retrieval_sources: list[str]
    content: str


class CodeSearchResponse(BaseModel):
    repository: str
    query: str
    branch: str | None = None
    commit_sha: str | None = None
    total_results: int
    results: list[CodeSearchResult]
