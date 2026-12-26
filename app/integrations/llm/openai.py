"""OpenAI LLM and embedding provider."""

from __future__ import annotations

from typing import TypeVar

from openai import AsyncOpenAI
from pydantic import BaseModel

from app.core.exceptions import ConfigurationError
from app.integrations.llm.base import LLMProvider

T = TypeVar("T", bound=BaseModel)


class OpenAIProvider(LLMProvider):
    """OpenAI implementation of the LLMProvider interface."""

    provider_name = "openai"

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = "gpt-4.1-mini",
        embedding_model_name: str = "text-embedding-3-small",
    ) -> None:
        if not api_key:
            raise ConfigurationError("OPENAI_API_KEY is not configured.")

        self._client = AsyncOpenAI(
            api_key=api_key,
            base_url="https://openrouter.ai/api/v1",
        )

        self.model_name = model_name
        self.embedding_model_name = embedding_model_name

    async def generate_text(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        temperature: float = 0.2,
    ) -> str:

        response = await self._client.chat.completions.create(
            model=self.model_name,
            messages=[
                {
                    "role": "system",
                    "content": system_instruction,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            temperature=temperature,
        )

        content = response.choices[0].message.content

        if not content:
            raise RuntimeError("OpenAI returned an empty response.")

        return content

    async def generate_structured(
        self,
        *,
        system_instruction: str,
        user_prompt: str,
        response_schema: type[T],
        temperature: float = 0.1,
    ) -> T:

        response = await self._client.chat.completions.parse(
            model=self.model_name,
            messages=[
                {
                    "role": "system",
                    "content": system_instruction,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            response_format=response_schema,
            max_tokens=4096,
            temperature=temperature,
        )

        message = response.choices[0].message

        if message.parsed is None:
            raise RuntimeError(
                f"OpenAI could not generate structured output: {message.refusal or 'No parsed response'}"
            )

        return message.parsed

    async def embed_texts(
        self,
        texts: list[str],
        *,
        dimension: int = 768,
    ) -> list[list[float]]:

        if not texts:
            return []

        response = await self._client.embeddings.create(
            model=self.embedding_model_name,
            input=texts,
            dimensions=dimension,
        )

        return [
            item.embedding
            for item in sorted(response.data, key=lambda item: item.index)
        ]