"""Google Gemini LLM and embedding provider adapter using google-genai."""

from __future__ import annotations

import asyncio
from typing import TypeVar

from google import genai
from google.genai import types
from pydantic import BaseModel

from app.core.exceptions import ConfigurationError, ExternalServiceError
from app.integrations.llm.base import LLMProvider

T = TypeVar("T", bound=BaseModel)


class GeminiProvider(LLMProvider):
    """Initial MVP LLM provider backed by the official google-genai SDK."""

    provider_name = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = "gemini-2.5-flash",
        embedding_model_name: str = "text-embedding-004",
    ) -> None:
        if not api_key:
            raise ConfigurationError(
                "GEMINI_API_KEY is not configured. Set GEMINI_API_KEY in your environment."
            )
        self.model_name = model_name
        self.embedding_model_name = embedding_model_name
        self._client = genai.Client(api_key=api_key)

    async def generate_text(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        temperature: float = 0.2,
    ) -> str:
        def _call() -> str:
            response = self._client.models.generate_content(
                model=self.model_name,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_instruction,
                    temperature=temperature,
                ),
            )
            return response.text or ""

        try:
            return await asyncio.to_thread(_call)
        except Exception as exc:
            raise ExternalServiceError(f"Gemini generation failed: {exc}") from exc

    async def generate_structured(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        response_schema: type[T],
        temperature: float = 0.1,
    ) -> T:
        def _call() -> T:
            response = self._client.models.generate_content(
                model=self.model_name,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_instruction,
                    temperature=temperature,
                    response_mime_type="application/json",
                    response_schema=response_schema,
                ),
            )
            if not response.text:
                raise ExternalServiceError("Gemini returned an empty structured response.")
            return response_schema.model_validate_json(response.text)

        try:
            return await asyncio.to_thread(_call)
        except ExternalServiceError:
            raise
        except Exception as exc:
            raise ExternalServiceError(f"Gemini structured generation failed: {exc}") from exc

    async def embed_texts(self, texts: list[str], *, dimension: int = 768) -> list[list[float]]:
        if not texts:
            return []

        def _call() -> list[list[float]]:
            response = self._client.models.embed_content(
                model=self.embedding_model_name,
                contents=texts,
                config=types.EmbedContentConfig(output_dimensionality=dimension),
            )
            embeddings = response.embeddings or []
            return [list(item.values or []) for item in embeddings]

        try:
            return await asyncio.to_thread(_call)
        except Exception as exc:
            raise ExternalServiceError(f"Gemini embedding generation failed: {exc}") from exc
