"""Dependency container wiring settings, DB, integrations, security, and services."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings, get_settings
from app.database.session import DatabaseManager
from app.integrations.github.client import GitHubClient
from app.integrations.github.pull_requests import GitHubPullRequestsAPI
from app.integrations.github.repositories import GitHubRepositoriesAPI
from app.integrations.github.workflows import GitHubWorkflowsAPI
from app.integrations.llm.base import LLMProvider
from app.integrations.llm.factory import build_llm_provider
from app.rag.embeddings import EmbeddingService
from app.security.approvals import ApprovalManager
from app.security.authorization import Authorizer
from app.services.ci_service import CIService
from app.services.code_analysis_service import CodeAnalysisService
from app.services.code_review_service import CodeReviewService
from app.services.github_credential_service import GitHubCredentialService
from app.services.indexing_service import IndexingService
from app.services.rag_service import RAGService
from app.services.repository_service import RepositoryService


@dataclass
class ServiceContainer:
    """Centralized runtime container injected into MCP handlers and FastAPI routes."""

    settings: Settings
    db: DatabaseManager
    authorizer: Authorizer
    approvals: ApprovalManager
    llm_provider: LLMProvider
    repository_service: RepositoryService
    indexing_service: IndexingService
    rag_service: RAGService
    code_analysis_service: CodeAnalysisService
    code_review_service: CodeReviewService
    ci_service: CIService

    def for_user(self, user_id: str) -> "ServiceContainer":
        """Build services using the authenticated user's GitHub credentials."""

        credential_service = GitHubCredentialService(
            db=self.db,
            settings=self.settings,
        )

        user_github_client = credential_service.get_client(user_id)

        return build_container(
            settings=self.settings,
            db=self.db,
            github_client=user_github_client,
            llm_provider=self.llm_provider,
            init_db=False,
        )


def build_container(
    settings: Settings | None = None,
    *,
    github_client: GitHubClient | None = None,
    llm_provider: LLMProvider | None = None,
    db: DatabaseManager | None = None,
    init_db: bool = False,
) -> ServiceContainer:
    """Construct a wired ServiceContainer with optional test overrides."""

    cfg = settings or get_settings()
    database = db or DatabaseManager.from_settings(cfg)

    if init_db:
        database.init_schema()

    gh = github_client or GitHubClient.from_settings(cfg)

    repos_api = GitHubRepositoriesAPI(gh)
    prs_api = GitHubPullRequestsAPI(gh)
    workflows_api = GitHubWorkflowsAPI(gh)

    llm = llm_provider or build_llm_provider(cfg)
    embeddings = EmbeddingService(llm, dimension=cfg.embedding_dimension)

    authorizer = Authorizer(cfg)
    approvals = ApprovalManager()

    repo_svc = RepositoryService(
        settings=cfg,
        repos_api=repos_api,
        prs_api=prs_api,
        authorizer=authorizer,
    )

    index_svc = IndexingService(
        settings=cfg,
        db=database,
        repos_api=repos_api,
        embedding_service=embeddings,
        authorizer=authorizer,
    )

    rag_svc = RAGService(
        db=database,
        embedding_service=embeddings,
        authorizer=authorizer,
    )

    analysis_svc = CodeAnalysisService(
        repository_service=repo_svc,
        rag_service=rag_svc,
        llm_provider=llm,
    )

    review_svc = CodeReviewService(
        db=database,
        prs_api=prs_api,
        llm_provider=llm,
        authorizer=authorizer,
    )

    ci_svc = CIService(
        db=database,
        workflows_api=workflows_api,
        llm_provider=llm,
        authorizer=authorizer,
    )

    return ServiceContainer(
        settings=cfg,
        db=database,
        authorizer=authorizer,
        approvals=approvals,
        llm_provider=llm,
        repository_service=repo_svc,
        indexing_service=index_svc,
        rag_service=rag_svc,
        code_analysis_service=analysis_svc,
        code_review_service=review_svc,
        ci_service=ci_svc,
    )
