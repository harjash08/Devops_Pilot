"""Supplementary repository indexing and status endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.dependencies import get_auth_context, get_container
from app.core.exceptions import DevOpsPilotError
from app.database.repositories import RepositoryStore
from app.security.authentication import AuthContext
from app.services.container import ServiceContainer


router = APIRouter(prefix="/repositories", tags=["repositories"])


class IndexRequest(BaseModel):
    repository: str
    branch: str | None = None
    max_files: int | None = None


@router.post("/index")
async def index_repository(
    payload: IndexRequest,
    container: ServiceContainer = Depends(get_container),  # noqa: B008
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
) -> dict:
    try:
        result = await container.indexing_service.index_repository(
            payload.repository,
            branch=payload.branch,
            max_files=payload.max_files,
            auth=auth,
        )
        return result.model_dump(mode="json")
    except DevOpsPilotError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.get("/{owner}/{repo}/index-status")
async def get_index_status(
    owner: str,
    repo: str,
    container: ServiceContainer = Depends(get_container),  # noqa: B008
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
) -> dict:
    try:
        container.authorizer.check_repository_access(owner, repo, action="read", auth=auth)
    except DevOpsPilotError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    with container.db.session() as session:
        store = RepositoryStore(session)
        db_repo = store.get_repository(owner, repo)
        if db_repo is None:
            raise HTTPException(status_code=404, detail=f"Repository '{owner}/{repo}' not indexed.")
        job = store.get_latest_job(db_repo.id)
        return {
            "repository": db_repo.full_name,
            "last_indexed_commit": db_repo.last_indexed_commit,
            "last_indexed_at": db_repo.last_indexed_at.isoformat()
            if db_repo.last_indexed_at
            else None,
            "latest_job": {
                "id": job.id,
                "branch": job.branch,
                "status": job.status,
                "files_indexed": job.files_indexed,
                "files_skipped": job.files_skipped,
                "chunks_created": job.chunks_created,
                "errors": job.errors_json or [],
            }
            if job
            else None,
        }
