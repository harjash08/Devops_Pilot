"""Deterministic local/test fallback LLM provider and factory."""

from __future__ import annotations

import hashlib
import math
from typing import Any, TypeVar
from app.integrations.llm.openai import OpenAIProvider
from pydantic import BaseModel

from app.core.config import Settings
from app.core.exceptions import ConfigurationError
from app.integrations.llm.base import LLMProvider
from app.integrations.llm.gemini import GeminiProvider

T = TypeVar("T", bound=BaseModel)


class DeterministicMockProvider(LLMProvider):
    """Offline deterministic provider for tests and demos when ALLOW_MOCK_LLM=true."""

    provider_name = "mock"
    model_name = "mock-local-v1"
    embedding_model_name = "mock-hash-embed-v1"

    async def generate_text(
        self,
        *,
        system_instruction: str,  # noqa: ARG002
        user_prompt: str,
        temperature: float = 0.2,  # noqa: ARG002
    ) -> str:
        return f"[Mock LLM summary] Analyzed {len(user_prompt)} characters of context."

    async def generate_structured(
        self,
        *,
        system_instruction: str,  # noqa: ARG002
        user_prompt: str,
        response_schema: type[T],
        temperature: float = 0.1,  # noqa: ARG002
    ) -> T:
        payload: dict[str, Any] = {}
        for name, field in response_schema.model_fields.items():
            annotation = str(field.annotation)
            if name in {"summary", "root_cause_summary"}:
                payload[name] = (
                    f"Heuristic offline analysis based on {len(user_prompt)} chars of context. "
                    "Configure GEMINI_API_KEY for full AI analysis."
                )
            elif name == "risk_level":
                payload[name] = "low"
            elif name == "confidence":
                payload[name] = 0.4
            elif "list[" in annotation:
                payload[name] = []
            elif field.default is not None and not str(field.default).startswith(
                "PydanticUndefined"
            ):
                payload[name] = field.default
            else:
                payload[name] = ""
        return response_schema.model_validate(payload)

    async def embed_texts(self, texts: list[str], *, dimension: int = 768) -> list[list[float]]:
        """Produce deterministic normalized bag-of-tokens hash embeddings."""
        vectors: list[list[float]] = []
        for text in texts:
            vec = [0.0] * dimension
            tokens = [t for t in text.lower().replace("_", " ").split() if len(t) > 1]
            if not tokens:
                vec[0] = 1.0
            for token in tokens:
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:4], "big") % dimension
                sign = 1.0 if digest[4] % 2 == 0 else -1.0
                vec[idx] += sign
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


def build_llm_provider(settings: Settings) -> LLMProvider:
    """Instantiate the configured LLM provider via the common interface."""
    provider = settings.default_llm_provider.strip().lower()

    if provider == "openai":
        if not settings.openai_api_key:
            raise ConfigurationError(
                "OPENAI_API_KEY is not configured."
            )

        return OpenAIProvider(
            api_key=settings.openai_api_key,
            model_name=settings.default_model,
            embedding_model_name=settings.default_embedding_model,
        )
    if provider == "gemini":
        if settings.gemini_api_key:
            return GeminiProvider(
                api_key=settings.gemini_api_key,
                model_name=settings.default_model,
                embedding_model_name=settings.default_embedding_model,
            )
        if settings.allow_mock_llm:
            return DeterministicMockProvider()
        raise ConfigurationError(
            "GEMINI_API_KEY is not set. Set GEMINI_API_KEY or enable ALLOW_MOCK_LLM=true."
        )

    
    if provider == "mock":
        return DeterministicMockProvider()
    raise ConfigurationError(
        f"Unsupported LLM provider {provider!r}. MVP supports 'gemini' (and 'mock' for testing)."
    )
