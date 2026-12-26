"""Batched embedding service wrapping the active LLMProvider."""

from __future__ import annotations

from app.integrations.llm.base import LLMProvider


class EmbeddingService:
    """Generates embeddings in bounded batches."""

    def __init__(
        self, provider: LLMProvider, *, dimension: int = 768, batch_size: int = 32
    ) -> None:
        self._provider = provider
        self._dimension = dimension
        self._batch_size = max(1, batch_size)

    @property
    def model_name(self) -> str:
        return self._provider.embedding_model_name

    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        results: list[list[float]] = []
        for idx in range(0, len(texts), self._batch_size):
            batch = texts[idx : idx + self._batch_size]
            vectors = await self._provider.embed_texts(batch, dimension=self._dimension)
            results.extend(vectors)
        return results

    async def embed_query(self, query: str) -> list[float]:
        vectors = await self._provider.embed_texts([query], dimension=self._dimension)
        return vectors[0] if vectors else []
