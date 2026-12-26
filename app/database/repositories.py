"""Data-access layer for repositories, indexed chunks, jobs, reports, and audit logs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.database.models import (
    AuditLog,
    CodeChunk,
    GitHubAccount,
    OAuthCredential,
    PullRequestReview,
    Repository,
    RepositoryFile,
    RepositoryIndexJob,
    ToolExecutionLog,
    WorkflowAnalysis,
)


class RepositoryStore:
    """Encapsulates persistence queries for indexed repositories and code chunks."""

    def __init__(self, session: Session) -> None:
        self.session = session

        # ============================================================
    # GITHUB ACCOUNT MANAGEMENT
    # ============================================================

    def get_github_account(
        self,
        github_user_id: str,
    ) -> GitHubAccount | None:
        """Retrieve a GitHub account using its GitHub user ID."""

        stmt = select(GitHubAccount).where(
            GitHubAccount.github_user_id == str(github_user_id)
        )

        return self.session.execute(stmt).scalar_one_or_none()

    def get_github_account_by_id(
        self,
        account_id: str,
    ) -> GitHubAccount | None:
        """Retrieve a GitHub account using its internal ID."""

        stmt = select(GitHubAccount).where(
            GitHubAccount.id == account_id
        )

        return self.session.execute(stmt).scalar_one_or_none()

    def get_github_accounts_for_user(
        self,
        user_id: str,
    ) -> list[GitHubAccount]:
        """Retrieve all GitHub accounts connected to a local user."""

        stmt = select(GitHubAccount).where(
            GitHubAccount.user_id == user_id
        )

        return list(self.session.execute(stmt).scalars().all())

    def create_or_update_github_account(
        self,
        *,
        user_id: str,
        github_user_id: str,
        login: str,
    ) -> GitHubAccount:
        """Create a GitHub account record or update its login."""

        account = self.get_github_account(github_user_id)

        if account is None:
            account = GitHubAccount(
                user_id=user_id,
                github_user_id=str(github_user_id),
                login=login,
            )

            self.session.add(account)
        else:
            # Do not silently transfer an existing GitHub account
            # to another local user.
            if account.user_id != user_id:
                raise ValueError(
                    "This GitHub account is already connected "
                    "to another DevOpsPilot user."
                )

            account.login = login

        self.session.flush()

        return account

    # ============================================================
    # OAUTH CREDENTIAL MANAGEMENT
    # ============================================================

    def get_oauth_credential(
        self,
        github_account_id: str,
        provider: str = "github",
    ) -> OAuthCredential | None:
        """Retrieve stored OAuth credentials for an account."""

        stmt = (
            select(OAuthCredential)
            .where(
                OAuthCredential.github_account_id == github_account_id,
                OAuthCredential.provider == provider,
            )
            .order_by(OAuthCredential.created_at.desc())
            .limit(1)
        )

        return self.session.execute(stmt).scalar_one_or_none()

    def save_oauth_credential(
        self,
        *,
        github_account_id: str,
        encrypted_access_token: str,
        encrypted_refresh_token: str | None = None,
        scopes: str | None = None,
        expires_at: datetime | None = None,
        provider: str = "github",
    ) -> OAuthCredential:
        """Save encrypted OAuth credentials or update existing credentials."""

        credential = self.get_oauth_credential(
            github_account_id=github_account_id,
            provider=provider,
        )

        if credential is None:
            credential = OAuthCredential(
                github_account_id=github_account_id,
                provider=provider,
                encrypted_access_token=encrypted_access_token,
                encrypted_refresh_token=encrypted_refresh_token,
                scopes=scopes,
                expires_at=expires_at,
            )

            self.session.add(credential)

        else:
            credential.encrypted_access_token = encrypted_access_token
            credential.encrypted_refresh_token = encrypted_refresh_token
            credential.scopes = scopes
            credential.expires_at = expires_at

        self.session.flush()

        return credential

    def delete_oauth_credential(
        self,
        github_account_id: str,
        provider: str = "github",
    ) -> None:
        """Remove stored credentials when a GitHub connection is revoked."""

        credential = self.get_oauth_credential(
            github_account_id=github_account_id,
            provider=provider,
        )

        if credential is not None:
            self.session.delete(credential)
            self.session.flush()

    def get_or_create_repository(
        self,
        *,
        owner: str,
        name: str,
        default_branch: str = "main",
        is_private: bool = False,
        language: str | None = None,
        description: str | None = None,
    ) -> Repository:
        full_name = f"{owner}/{name}"
        stmt = select(Repository).where(Repository.owner == owner, Repository.name == name)
        repo = self.session.execute(stmt).scalar_one_or_none()
        if repo is None:
            repo = Repository(
                owner=owner,
                name=name,
                full_name=full_name,
                default_branch=default_branch,
                is_private=is_private,
                language=language,
                description=description,
            )
            self.session.add(repo)
            self.session.flush()
        else:
            repo.default_branch = default_branch
            repo.is_private = is_private
            if language is not None:
                repo.language = language
            if description is not None:
                repo.description = description
        return repo

    def get_repository(self, owner: str, name: str) -> Repository | None:
        stmt = select(Repository).where(Repository.owner == owner, Repository.name == name)
        return self.session.execute(stmt).scalar_one_or_none()

    def create_index_job(
        self, *, repository_id: str, branch: str, commit_sha: str
    ) -> RepositoryIndexJob:
        job = RepositoryIndexJob(
            repository_id=repository_id,
            branch=branch,
            commit_sha=commit_sha,
            status="running",
        )
        self.session.add(job)
        self.session.flush()
        return job

    def complete_index_job(
        self,
        job: RepositoryIndexJob,
        *,
        status: str,
        files_discovered: int,
        files_indexed: int,
        files_skipped: int,
        chunks_created: int,
        errors: list[str],
    ) -> RepositoryIndexJob:
        job.status = status
        job.files_discovered = files_discovered
        job.files_indexed = files_indexed
        job.files_skipped = files_skipped
        job.chunks_created = chunks_created
        job.errors_json = errors
        job.completed_at = datetime.now(UTC)
        self.session.flush()
        return job

    def replace_branch_index(
        self,
        *,
        repository: Repository,
        branch: str,
        commit_sha: str,
        files: list[RepositoryFile],
        chunks: list[CodeChunk],
    ) -> None:
        """Atomically replace indexed files and chunks for a repository branch."""
        self.session.execute(
            delete(CodeChunk).where(
                CodeChunk.repository_id == repository.id, CodeChunk.branch == branch
            )
        )
        self.session.execute(
            delete(RepositoryFile).where(
                RepositoryFile.repository_id == repository.id, RepositoryFile.branch == branch
            )
        )
        self.session.add_all(files)
        self.session.add_all(chunks)
        repository.last_indexed_commit = commit_sha
        repository.last_indexed_at = datetime.now(UTC)
        self.session.flush()

    def get_chunks(
        self,
        *,
        repository_id: str,
        branch: str | None = None,
    ) -> list[CodeChunk]:
        stmt = select(CodeChunk).where(CodeChunk.repository_id == repository_id)
        if branch:
            stmt = stmt.where(CodeChunk.branch == branch)
        return list(self.session.execute(stmt).scalars().all())

    def get_latest_job(self, repository_id: str) -> RepositoryIndexJob | None:
        stmt = (
            select(RepositoryIndexJob)
            .where(RepositoryIndexJob.repository_id == repository_id)
            .order_by(RepositoryIndexJob.started_at.desc())
            .limit(1)
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def vector_search_pg(
        self,
        *,
        repository_id: str,
        query_vector: list[float],
        branch: str | None = None,
        limit: int = 20,
    ) -> list[tuple[CodeChunk, float]]:
        """Use native pgvector cosine distance when running against PostgreSQL."""
        distance = CodeChunk.embedding.cosine_distance(query_vector).label("distance")
        stmt = select(CodeChunk, distance).where(
            CodeChunk.repository_id == repository_id,
            CodeChunk.embedding.is_not(None),
        )
        if branch:
            stmt = stmt.where(CodeChunk.branch == branch)
        stmt = stmt.order_by(distance.asc()).limit(limit)
        rows = self.session.execute(stmt).all()
        return [(chunk, max(0.0, 1.0 - float(dist))) for chunk, dist in rows]

    def save_pr_review(
        self,
        *,
        repository_id: str | None,
        pull_number: int,
        risk_level: str,
        summary: str,
        findings: list[dict[str, Any]],
    ) -> PullRequestReview:
        record = PullRequestReview(
            repository_id=repository_id,
            pull_number=pull_number,
            risk_level=risk_level,
            summary=summary,
            findings_json=findings,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def save_workflow_analysis(
        self,
        *,
        repository_id: str | None,
        run_id: int,
        workflow_name: str | None,
        root_cause_summary: str,
        evidence: list[str],
        suggested_fixes: list[str],
    ) -> WorkflowAnalysis:
        record = WorkflowAnalysis(
            repository_id=repository_id,
            run_id=run_id,
            workflow_name=workflow_name,
            root_cause_summary=root_cause_summary,
            evidence_json=evidence,
            suggested_fixes_json=suggested_fixes,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def log_tool_execution(
        self,
        *,
        tool_name: str,
        actor_id: str,
        repository: str | None,
        status: str,
        duration_ms: int,
        error_code: str | None = None,
    ) -> None:
        self.session.add(
            ToolExecutionLog(
                tool_name=tool_name,
                actor_id=actor_id,
                repository=repository,
                status=status,
                duration_ms=duration_ms,
                error_code=error_code,
            )
        )

    def log_audit(
        self,
        *,
        actor_id: str,
        action: str,
        target: str | None,
        outcome: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.session.add(
            AuditLog(
                actor_id=actor_id,
                action=action,
                target=target,
                outcome=outcome,
                metadata_json=metadata or {},
            )
        )
