"""Unit tests for Tree-sitter parsing, code chunking, and hybrid BM25 + vector search."""

from __future__ import annotations

from app.database.models import CodeChunk
from app.rag.chunker import chunk_source_file
from app.rag.hybrid_search import bm25_search, reciprocal_rank_fusion, vector_search
from app.rag.parser import detect_language, parse_symbols


def test_detect_language() -> None:
    assert detect_language("src/app.py") == "python"
    assert detect_language("web/index.tsx") == "tsx"
    assert detect_language("Dockerfile") == "dockerfile"
    assert detect_language("README.md") == "markdown"


def test_tree_sitter_parses_python_symbols() -> None:
    source = (
        "import os\n\n"
        "def helper(x: int) -> int:\n"
        "    return x + 1\n\n"
        "class Worker:\n"
        "    def run(self) -> None:\n"
        "        pass\n"
    )
    symbols = parse_symbols(source, "python")
    names = [(s.name, s.symbol_type) for s in symbols]
    assert ("helper", "function") in names
    assert ("Worker", "class") in names


def test_chunk_source_file_preserves_symbols_and_line_bounds() -> None:
    source = (
        "import math\n\n"
        "def compute_area(radius: float) -> float:\n"
        "    return math.pi * radius * radius\n"
    )
    chunks = chunk_source_file("geometry.py", source)
    assert len(chunks) >= 2
    func_chunk = next(c for c in chunks if c.symbol_name == "compute_area")
    assert func_chunk.start_line == 3
    assert func_chunk.end_line == 4
    assert func_chunk.language == "python"


def test_hybrid_rrf_fuses_keyword_and_vector_hits() -> None:
    c1 = CodeChunk(
        id="1",
        repository_id="r",
        owner="acme",
        repo_name="demo",
        branch="main",
        commit_sha="abc",
        file_path="auth.py",
        symbol_name="verify_jwt_token",
        start_line=1,
        end_line=10,
        content="def verify_jwt_token(token): pass",
        embedding_model="mock",
        embedding=[1.0, 0.0, 0.0],
    )
    c2 = CodeChunk(
        id="2",
        repository_id="r",
        owner="acme",
        repo_name="demo",
        branch="main",
        commit_sha="abc",
        file_path="math_utils.py",
        symbol_name="add",
        start_line=1,
        end_line=5,
        content="def add(a, b): return a + b",
        embedding_model="mock",
        embedding=[0.0, 1.0, 0.0],
    )
    kw = bm25_search("verify jwt", [c1, c2])
    vec = vector_search([0.9, 0.1, 0.0], [c1, c2])
    fused = reciprocal_rank_fusion(keyword_results=kw, vector_results=vec, limit=5)
    assert fused[0].chunk.id == "1"
    assert "keyword" in fused[0].retrieval_sources
    assert "vector" in fused[0].retrieval_sources
