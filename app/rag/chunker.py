"""Syntax-aware code chunker with line-bounded sliding-window fallback."""

from __future__ import annotations

from dataclasses import dataclass

from app.rag.parser import detect_language, parse_symbols


@dataclass(frozen=True)
class CodeChunkData:
    """Intermediate chunk representation ready for embedding and DB storage."""

    file_path: str
    file_type: str
    language: str | None
    symbol_name: str | None
    symbol_type: str | None
    chunk_index: int
    start_line: int
    end_line: int
    content: str


def _classify_file_type(language: str | None) -> str:
    if language in {"markdown"}:
        return "doc"
    if language in {"yaml", "json", "toml"}:
        return "config"
    return "code"


def _split_lines_with_overlap(
    text: str,
    *,
    base_line: int,
    max_chars: int,
    overlap_chars: int,
) -> list[tuple[int, int, str]]:
    """Split text into chunks respecting line boundaries and line-number metadata."""
    lines = text.splitlines()
    if not lines:
        return []

    windows: list[tuple[int, int, str]] = []
    start_idx = 0
    total_lines = len(lines)

    while start_idx < total_lines:
        char_count = 0
        end_idx = start_idx
        while end_idx < total_lines:
            line_len = len(lines[end_idx]) + 1
            if end_idx > start_idx and char_count + line_len > max_chars:
                break
            char_count += line_len
            end_idx += 1

        chunk_text = "\n".join(lines[start_idx:end_idx])
        windows.append((base_line + start_idx, base_line + end_idx - 1, chunk_text))

        if end_idx >= total_lines:
            break

        # Step back to provide context overlap without infinite looping.
        overlap_accum = 0
        new_start = end_idx
        while new_start > start_idx + 1 and overlap_accum < overlap_chars:
            new_start -= 1
            overlap_accum += len(lines[new_start]) + 1
        start_idx = new_start

    return windows


def chunk_source_file(
    file_path: str,
    content: str,
    *,
    max_chars: int = 2400,
    overlap_chars: int = 200,
) -> list[CodeChunkData]:
    """Chunk a source file using Tree-sitter symbols when available, else fallback windows."""
    if not content.strip():
        return []

    language = detect_language(file_path)
    file_type = _classify_file_type(language)
    symbols = parse_symbols(content, language)

    chunks: list[CodeChunkData] = []
    chunk_index = 0

    if symbols:
        # Include module header (imports, constants, module docstring) if present.
        first_symbol_line = symbols[0].start_line
        lines = content.splitlines()
        if first_symbol_line > 1:
            header = "\n".join(lines[: first_symbol_line - 1]).strip()
            if header:
                for s_line, e_line, part in _split_lines_with_overlap(
                    header, base_line=1, max_chars=max_chars, overlap_chars=overlap_chars
                ):
                    chunks.append(
                        CodeChunkData(
                            file_path=file_path,
                            file_type=file_type,
                            language=language,
                            symbol_name="<module_header>",
                            symbol_type="header",
                            chunk_index=chunk_index,
                            start_line=s_line,
                            end_line=e_line,
                            content=part,
                        )
                    )
                    chunk_index += 1

        for symbol in symbols:
            if len(symbol.text) <= max_chars:
                chunks.append(
                    CodeChunkData(
                        file_path=file_path,
                        file_type=file_type,
                        language=language,
                        symbol_name=symbol.name,
                        symbol_type=symbol.symbol_type,
                        chunk_index=chunk_index,
                        start_line=symbol.start_line,
                        end_line=symbol.end_line,
                        content=symbol.text,
                    )
                )
                chunk_index += 1
            else:
                for s_line, e_line, part in _split_lines_with_overlap(
                    symbol.text,
                    base_line=symbol.start_line,
                    max_chars=max_chars,
                    overlap_chars=overlap_chars,
                ):
                    chunks.append(
                        CodeChunkData(
                            file_path=file_path,
                            file_type=file_type,
                            language=language,
                            symbol_name=symbol.name,
                            symbol_type=symbol.symbol_type,
                            chunk_index=chunk_index,
                            start_line=s_line,
                            end_line=e_line,
                            content=part,
                        )
                    )
                    chunk_index += 1
        return chunks

    # Fallback: line-bounded sliding windows for configs, docs, or unsupported languages.
    for s_line, e_line, part in _split_lines_with_overlap(
        content, base_line=1, max_chars=max_chars, overlap_chars=overlap_chars
    ):
        chunks.append(
            CodeChunkData(
                file_path=file_path,
                file_type=file_type,
                language=language,
                symbol_name=None,
                symbol_type=None,
                chunk_index=chunk_index,
                start_line=s_line,
                end_line=e_line,
                content=part,
            )
        )
        chunk_index += 1

    return chunks
