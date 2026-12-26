"""Hybrid retrieval combining BM25 keyword search and dense vector similarity via RRF."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from rank_bm25 import BM25Okapi

from app.database.models import CodeChunk

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


@dataclass(frozen=True)
class RankedChunk:
    """A retrieved chunk scored by fused hybrid ranking."""

    chunk: CodeChunk
    score: float
    retrieval_sources: list[str]


def _tokenize(text: str) -> list[str]:
    """Split identifiers and prose into lowercase searchable tokens (camelCase-aware)."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    tokens: list[str] = []
    for match in _TOKEN_RE.findall(expanded.lower()):
        tokens.append(match)
        if "_" in match:
            tokens.extend(part for part in match.split("_") if part)
    return tokens


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=False))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def bm25_search(
    query: str, chunks: list[CodeChunk], *, limit: int = 20
) -> list[tuple[CodeChunk, float]]:
    """Rank chunks using BM25 over path, symbol name, and chunk content."""
    if not chunks or not query.strip():
        return []

    query_tokens = _tokenize(query)
    if not query_tokens:
        return []

    corpus = [
        _tokenize(f"{chunk.file_path} {chunk.symbol_name or ''} {chunk.content}")
        for chunk in chunks
    ]
    bm25 = BM25Okapi(corpus)
    scores = bm25.get_scores(query_tokens)

    scored = [
        (chunk, float(score))
        for chunk, score in zip(chunks, scores, strict=False)
        if float(score) > 0.0
    ]

    # BM25Okapi IDF becomes 0 when a term appears in >= N/2 docs (common on tiny repos).
    # Fall back to normalized token overlap so exact keyword matches are never dropped.
    if not scored:
        q_set = set(query_tokens)
        for chunk, doc_tokens in zip(chunks, corpus, strict=False):
            overlap = len(q_set & set(doc_tokens))
            if overlap > 0:
                scored.append((chunk, overlap / len(q_set)))

    scored.sort(key=lambda item: item[1], reverse=True)
    return scored[:limit]


def vector_search(
    query_vector: list[float], chunks: list[CodeChunk], *, limit: int = 20
) -> list[tuple[CodeChunk, float]]:
    """Compute in-memory cosine similarity fallback (used on SQLite / small repos)."""
    if not query_vector or not chunks:
        return []

    scored: list[tuple[CodeChunk, float]] = []
    for chunk in chunks:
        if chunk.embedding:
            sim = _cosine_similarity(query_vector, chunk.embedding)
            if sim > 0.0:
                scored.append((chunk, sim))
    scored.sort(key=lambda item: item[1], reverse=True)
    return scored[:limit]


def reciprocal_rank_fusion(
    *,
    keyword_results: list[tuple[CodeChunk, float]],
    vector_results: list[tuple[CodeChunk, float]],
    limit: int = 10,
    rrf_k: int = 60,
) -> list[RankedChunk]:
    """Fuse keyword and semantic rankings using Reciprocal Rank Fusion (RRF)."""
    scores: dict[str, float] = {}
    sources: dict[str, list[str]] = {}
    chunk_map: dict[str, CodeChunk] = {}

    for rank, (chunk, _score) in enumerate(keyword_results, start=1):
        chunk_map[chunk.id] = chunk
        scores[chunk.id] = scores.get(chunk.id, 0.0) + 1.0 / (rrf_k + rank)
        sources.setdefault(chunk.id, []).append("keyword")

    for rank, (chunk, _score) in enumerate(vector_results, start=1):
        chunk_map[chunk.id] = chunk
        scores[chunk.id] = scores.get(chunk.id, 0.0) + 1.0 / (rrf_k + rank)
        if "vector" not in sources.setdefault(chunk.id, []):
            sources[chunk.id].append("vector")

    ranked = [
        RankedChunk(
            chunk=chunk_map[cid],
            score=round(score, 6),
            retrieval_sources=sources[cid],
        )
        for cid, score in scores.items()
    ]
    ranked.sort(key=lambda item: item.score, reverse=True)
    return ranked[:limit]
