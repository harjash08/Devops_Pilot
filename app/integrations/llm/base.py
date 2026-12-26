"""Provider-independent LLM and embedding interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class LLMProvider(ABC):
    """Abstract interface allowing Gemini, OpenAI, Anthropic, or mock adapters."""

    provider_name: str
    model_name: str
    embedding_model_name: str

    @abstractmethod
    async def generate_text(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        temperature: float = 0.2,
    ) -> str:
        """Generate free-form text response from system + user prompt."""

    @abstractmethod
    async def generate_structured(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        response_schema: type[T],
        temperature: float = 0.1,
    ) -> T:
        """Generate a validated Pydantic object adhering to `response_schema`."""

    @abstractmethod
    async def embed_texts(self, texts: list[str], *, dimension: int = 768) -> list[list[float]]:
        """Generate dense vector embeddings for a batch of text chunks."""
