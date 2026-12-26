"""RAG hybrid code retrieval service combining BM25 keyword and vector similarity search."""

from __future__ import annotations

from app.core.exceptions import RepositoryNotIndexedError
from app.database.repositories import RepositoryStore
from app.database.session import DatabaseManager
from app.rag.embeddings import EmbeddingService
from app.rag.hybrid_search import bm25_search, reciprocal_rank_fusion, vector_search
from app.schemas.repository import CodeSearchResponse, CodeSearchResult
from app.security.authentication import AuthContext
from app.security.authorization import Authorizer
from app.security.validation import parse_repo_full_name, validate_git_ref


class RAGService:
    """Retrieves relevant code chunks with file path and line number citations."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        embedding_service: EmbeddingService,
        authorizer: Authorizer,
    ) -> None:
        self._db = db
        self._embeddings = embedding_service
        self._authorizer = authorizer

    async def search_code(
        self,
        repository: str,
        query: str,
        *,
        branch: str | None = None,
        limit: int = 8,
        auth: AuthContext | None = None,
    ) -> CodeSearchResponse:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        safe_branch = validate_git_ref(branch)
        bounded_limit = max(1, min(limit, 25))

        with self._db.session() as session:
            store = RepositoryStore(session)
            db_repo = store.get_repository(owner, repo)
            if db_repo is None:
                raise RepositoryNotIndexedError(
                    f"Repository '{owner}/{repo}' is not indexed yet. Run index_repository first."
                )
            chunks = store.get_chunks(repository_id=db_repo.id, branch=safe_branch)
            repo_id = db_repo.id
            commit_sha = db_repo.last_indexed_commit

        if not chunks:
            raise RepositoryNotIndexedError(
                f"No indexed code chunks found for '{owner}/{repo}'"
                + (f" on branch '{safe_branch}'." if safe_branch else ".")
            )

        keyword_hits = bm25_search(query, chunks, limit=max(20, bounded_limit * 3))
        query_vector = await self._embeddings.embed_query(query)

        if self._db.engine.dialect.name == "postgresql" and query_vector:
            with self._db.session() as session:
                store = RepositoryStore(session)
                vector_hits = store.vector_search_pg(
                    repository_id=repo_id,
                    query_vector=query_vector,
                    branch=safe_branch,
                    limit=max(20, bounded_limit * 3),
                )
        else:
            vector_hits = vector_search(query_vector, chunks, limit=max(20, bounded_limit * 3))

        fused = reciprocal_rank_fusion(
            keyword_results=keyword_hits,
            vector_results=vector_hits,
            limit=bounded_limit,
        )

        results = [
            CodeSearchResult(
                file_path=item.chunk.file_path,
                language=item.chunk.language,
                symbol_name=item.chunk.symbol_name,
                symbol_type=item.chunk.symbol_type,
                start_line=item.chunk.start_line,
                end_line=item.chunk.end_line,
                score=item.score,
                retrieval_sources=item.retrieval_sources,
                content=item.chunk.content,
            )
            for item in fused
        ]

        return CodeSearchResponse(
            repository=f"{owner}/{repo}",
            query=query,
            branch=safe_branch,
            commit_sha=commit_sha,
            total_results=len(results),
            results=results,
        )
