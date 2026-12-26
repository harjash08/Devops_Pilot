"""Repository indexing service: filter, Tree-sitter parse, chunk, embed, and persist."""

from __future__ import annotations

from datetime import UTC, datetime

from app.core.config import Settings
from app.core.exceptions import DevOpsPilotError
from app.core.logging import get_logger
from app.database.models import CodeChunk, RepositoryFile
from app.database.repositories import RepositoryStore
from app.database.session import DatabaseManager
from app.integrations.github.repositories import GitHubRepositoriesAPI
from app.rag.chunker import CodeChunkData, chunk_source_file
from app.rag.embeddings import EmbeddingService
from app.rag.parser import detect_language, is_supported_file
from app.schemas.repository import IndexRepositoryResult
from app.security.authentication import AuthContext
from app.security.authorization import Authorizer
from app.security.redaction import is_sensitive_filename, redact_secrets
from app.security.validation import parse_repo_full_name, validate_git_ref

logger = get_logger(__name__)


class IndexingService:
    """Indexes authorized GitHub repositories into PostgreSQL/pgvector (or SQLite in tests)."""

    def __init__(
        self,
        *,
        settings: Settings,
        db: DatabaseManager,
        repos_api: GitHubRepositoriesAPI,
        embedding_service: EmbeddingService,
        authorizer: Authorizer,
    ) -> None:
        self._settings = settings
        self._db = db
        self._repos = repos_api
        self._embeddings = embedding_service
        self._authorizer = authorizer

    def _should_exclude_path(self, path: str) -> bool:
        parts = path.replace("\\", "/").split("/")
        if any(part in self._settings.excluded_path_set for part in parts):
            return True
        if is_sensitive_filename(path):
            return True
        return False

    async def index_repository(
        self,
        repository: str,
        *,
        branch: str | None = None,
        max_files: int | None = None,
        auth: AuthContext | None = None,
    ) -> IndexRepositoryResult:
        owner, repo = parse_repo_full_name(repository)
        self._authorizer.check_repository_access(owner, repo, action="read", auth=auth)
        safe_branch = validate_git_ref(branch)

        meta = await self._repos.get_repository(owner, repo)
        target_branch = safe_branch or str(meta.get("default_branch", "main"))
        branch_info = await self._repos.get_branch(owner, repo, target_branch)
        commit_sha = str((branch_info.get("commit") or {}).get("sha") or target_branch)

        tree_data = await self._repos.get_tree(owner, repo, commit_sha, recursive=True)
        raw_tree = tree_data.get("tree", [])

        file_limit = min(
            max_files or self._settings.index_max_files, self._settings.index_max_files
        )
        candidates: list[dict] = []
        skipped = 0

        for item in raw_tree:
            if item.get("type") != "blob":
                continue
            path = str(item.get("path", ""))
            size = int(item.get("size", 0) or 0)
            if (
                not path
                or self._should_exclude_path(path)
                or not is_supported_file(path)
                or size > self._settings.index_max_file_size_bytes
            ):
                skipped += 1
                continue
            candidates.append(item)

        files_discovered = len(candidates) + skipped
        if len(candidates) > file_limit:
            skipped += len(candidates) - file_limit
            candidates = candidates[:file_limit]

        with self._db.session() as session:
            store = RepositoryStore(session)
            db_repo = store.get_or_create_repository(
                owner=owner,
                name=repo,
                default_branch=str(meta.get("default_branch", "main")),
                is_private=bool(meta.get("private", False)),
                language=meta.get("language"),
                description=meta.get("description"),
            )
            job = store.create_index_job(
                repository_id=db_repo.id, branch=target_branch, commit_sha=commit_sha
            )
            repo_id = db_repo.id
            job_id = job.id

        errors: list[str] = []
        repo_files: list[RepositoryFile] = []
        all_chunk_data: list[CodeChunkData] = []
        total_bytes = 0
        files_indexed = 0

        for item in candidates:
            path = str(item["path"])
            size = int(item.get("size", 0) or 0)
            if total_bytes + size > self._settings.index_max_total_bytes:
                skipped += 1
                continue
            try:
                file_obj = await self._repos.get_file_content(
                    owner,
                    repo,
                    path,
                    ref=commit_sha,
                    max_bytes=self._settings.index_max_file_size_bytes,
                )
            except DevOpsPilotError as exc:
                errors.append(f"{path}: {exc.message}")
                skipped += 1
                continue

            sanitized = redact_secrets(str(file_obj["content"]))
            chunks = chunk_source_file(
                path,
                sanitized,
                max_chars=self._settings.index_chunk_max_chars,
                overlap_chars=self._settings.index_chunk_overlap_chars,
            )
            if not chunks:
                skipped += 1
                continue

            total_bytes += int(file_obj.get("size", size))
            files_indexed += 1
            repo_files.append(
                RepositoryFile(
                    repository_id=repo_id,
                    branch=target_branch,
                    commit_sha=commit_sha,
                    file_path=path,
                    blob_sha=item.get("sha") or file_obj.get("sha"),
                    language=detect_language(path),
                    size_bytes=int(file_obj.get("size", size)),
                )
            )
            all_chunk_data.extend(chunks)

        texts = [
            f"File: {c.file_path}\nSymbol: {c.symbol_name or ''}\n\n{c.content}"
            for c in all_chunk_data
        ]
        embeddings: list[list[float]] = []
        if texts:
            embeddings = await self._embeddings.embed_batch(texts)

        db_chunks: list[CodeChunk] = []
        for idx, chunk_data in enumerate(all_chunk_data):
            vector = embeddings[idx] if idx < len(embeddings) else None
            db_chunks.append(
                CodeChunk(
                    repository_id=repo_id,
                    owner=owner,
                    repo_name=repo,
                    branch=target_branch,
                    commit_sha=commit_sha,
                    file_path=chunk_data.file_path,
                    file_type=chunk_data.file_type,
                    language=chunk_data.language,
                    symbol_name=chunk_data.symbol_name,
                    symbol_type=chunk_data.symbol_type,
                    chunk_index=chunk_data.chunk_index,
                    start_line=chunk_data.start_line,
                    end_line=chunk_data.end_line,
                    content=chunk_data.content,
                    embedding_model=self._embeddings.model_name,
                    embedding=vector,
                )
            )

        status: str
        if files_indexed == 0 and errors:
            status = "failed"
        elif errors:
            status = "partial"
        else:
            status = "completed"

        with self._db.session() as session:
            store = RepositoryStore(session)
            db_repo = store.get_or_create_repository(owner=owner, name=repo)
            store.replace_branch_index(
                repository=db_repo,
                branch=target_branch,
                commit_sha=commit_sha,
                files=repo_files,
                chunks=db_chunks,
            )
            job = store.get_latest_job(db_repo.id)
            if job is not None:
                store.complete_index_job(
                    job,
                    status=status,
                    files_discovered=files_discovered,
                    files_indexed=files_indexed,
                    files_skipped=skipped,
                    chunks_created=len(db_chunks),
                    errors=errors,
                )
            store.log_audit(
                actor_id=auth.user_id if auth else "local",
                action="index_repository",
                target=f"{owner}/{repo}@{target_branch}",
                outcome=status,
                metadata={
                    "commit_sha": commit_sha,
                    "files_indexed": files_indexed,
                    "chunks_created": len(db_chunks),
                },
            )

        logger.info(
            "repository_indexed",
            repository=f"{owner}/{repo}",
            branch=target_branch,
            commit_sha=commit_sha,
            files_indexed=files_indexed,
            chunks_created=len(db_chunks),
            status=status,
        )

        return IndexRepositoryResult(
            repository=f"{owner}/{repo}",
            branch=target_branch,
            commit_sha=commit_sha,
            job_id=job_id,
            status=status,  # type: ignore[arg-type]
            files_discovered=files_discovered,
            files_indexed=files_indexed,
            files_skipped=skipped,
            chunks_created=len(db_chunks),
            embedding_model=self._embeddings.model_name,
            errors=errors,
            completed_at=datetime.now(UTC),
        )
