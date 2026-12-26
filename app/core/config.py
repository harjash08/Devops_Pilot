"""Centralized application settings loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from dotenv import load_dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

load_dotenv()


class Settings(BaseSettings):
    """Typed configuration for DevOpsPilot."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = "DevOpsPilot"
    app_host: str = "127.0.0.1"
    app_port: int = 8002
    log_level: str = "INFO"
    github_mcp_redirect_uri: str = (
    "http://localhost:8002/auth/github/login/callback"
)

    mcp_authorization_success_url: str = "https://devops-pilot-nvwj.onrender.com/"
    # MCP server transport
    mcp_transport: Literal["stdio", "streamable-http"] = "stdio"
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8003
    mcp_allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    mcp_resource_url: str = "http://localhost:8003/mcp"
    oauth_issuer_url: str = "http://localhost:8002"

    # Database (PostgreSQL + pgvector recommended; SQLite supported for local tests)
    database_url: str = "postgresql+psycopg://devopspilot:devopspilot@localhost:5433/devopspilot"

    # GitHub integration
    github_token: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""
    github_redirect_uri: str = "http://localhost:8002/auth/github/callback"
    github_app_id: str = ""
    github_private_key_path: str = ""
    github_api_base_url: str = "https://api.github.com"
    github_timeout_seconds: float = 30.0
    github_allowed_repos: str = ""

    # LLM provider settings
    default_llm_provider: str = "gemini"
    default_model: str = "gemini-2.5-flash"
    default_embedding_model: str = "text-embedding-3-small"
    embedding_dimension: int = 768
    gemini_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    allow_mock_llm: bool = False

    encryption_key: str = os.getenv("ENCRYPTION_KEY", "")
    jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "")
    api_auth_token: str = ""
    rate_limit_requests_per_minute: int = Field(default=60, ge=1, le=10000)

    # Repository indexing limits
    index_max_files: int = Field(default=500, ge=1, le=10000)
    index_max_file_size_bytes: int = Field(default=524_288, ge=1024, le=10_485_760)
    index_max_total_bytes: int = Field(default=20_971_520, ge=10_240, le=524_288_000)
    index_chunk_max_chars: int = Field(default=2400, ge=200, le=20_000)
    index_chunk_overlap_chars: int = Field(default=200, ge=0, le=4000)
    index_excluded_paths: str = (
        ".git,.venv,venv,node_modules,dist,build,__pycache__,"
        ".pytest_cache,.mypy_cache,.ruff_cache,coverage,.next,target,vendor"
    )

    @field_validator("github_api_base_url")
    @classmethod
    def strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @property
    def excluded_path_set(self) -> frozenset[str]:
        return frozenset(p.strip() for p in self.index_excluded_paths.split(",") if p.strip())

    @property
    def allowed_repo_set(self) -> frozenset[str]:
        return frozenset(
            r.strip().lower() for r in self.github_allowed_repos.split(",") if r.strip()
        )

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.strip() for o in self.mcp_allowed_origins.split(",") if o.strip()]

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith(("postgresql://", "postgresql+"))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
