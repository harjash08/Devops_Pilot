"""Tree-sitter syntax-aware parser for extracting symbols and code blocks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from tree_sitter import Node
from tree_sitter_language_pack import get_parser

from app.core.logging import get_logger

logger = get_logger(__name__)

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".sql": "sql",
    ".sh": "bash",
    ".bash": "bash",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".md": "markdown",
}

TEXT_EXTENSIONS: frozenset[str] = frozenset(EXTENSION_TO_LANGUAGE.keys()) | frozenset(
    {".txt", ".cfg", ".ini", ".env.example", ".dockerfile", ".html", ".css", ".scss", ".xml"}
)

_SYMBOL_NODE_TYPES: dict[str, str] = {
    "function_definition": "function",
    "async_function_definition": "function",
    "function_declaration": "function",
    "method_definition": "method",
    "method_declaration": "method",
    "class_definition": "class",
    "class_declaration": "class",
    "interface_declaration": "interface",
    "struct_item": "struct",
    "enum_item": "enum",
    "impl_item": "impl",
    "trait_item": "trait",
    "type_declaration": "type",
    "decorated_definition": "decorated",
}


@dataclass(frozen=True)
class ParsedSymbol:
    """Extracted top-level code symbol with 1-indexed line bounds."""

    name: str
    symbol_type: str
    start_line: int
    end_line: int
    text: str


def detect_language(file_path: str) -> str | None:
    """Detect programming or config language from filename/extension."""
    posix = PurePosixPath(file_path)
    name = posix.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name == "makefile":
        return "make"
    return EXTENSION_TO_LANGUAGE.get(posix.suffix.lower())


def is_supported_file(file_path: str) -> bool:
    """Return True if the file should be considered for indexing."""
    posix = PurePosixPath(file_path)
    name = posix.name.lower()
    if name in {"dockerfile", "makefile", "readme", "license"} or name.endswith(".env.example"):
        return True
    return posix.suffix.lower() in TEXT_EXTENSIONS


def _extract_symbol_name(node: Node, source_bytes: bytes) -> str | None:
    if node.type == "decorated_definition":
        for child in node.children:
            if child.type in {
                "function_definition",
                "async_function_definition",
                "class_definition",
            }:
                return _extract_symbol_name(child, source_bytes)
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return source_bytes[name_node.start_byte : name_node.end_byte].decode(
            "utf-8", errors="replace"
        )
    return None


def parse_symbols(source: str, language: str | None) -> list[ParsedSymbol]:
    """Parse source code with Tree-sitter and extract top-level symbols.

    Falls back gracefully to an empty list when the language grammar is unavailable.
    """
    if not language or language in {"markdown", "yaml", "json", "toml", "dockerfile", "make"}:
        return []

    try:
        parser = get_parser(language)  # type: ignore[arg-type]
    except Exception as exc:
        logger.debug("tree_sitter_parser_unavailable", language=language, error=str(exc))
        return []

    source_bytes = source.encode("utf-8", errors="replace")
    tree = parser.parse(source_bytes)
    root = tree.root_node

    symbols: list[ParsedSymbol] = []
    for child in root.children:
        node = child
        node_type = child.type

        if node_type == "export_statement":
            for sub in child.children:
                if sub.type in _SYMBOL_NODE_TYPES:
                    node = sub
                    node_type = sub.type
                    break

        mapped_kind = _SYMBOL_NODE_TYPES.get(node_type)
        if not mapped_kind:
            continue

        symbol_name = _extract_symbol_name(node, source_bytes) or "<anonymous>"
        if mapped_kind == "decorated":
            for sub in node.children:
                if sub.type == "class_definition":
                    mapped_kind = "class"
                    break
                if sub.type in {"function_definition", "async_function_definition"}:
                    mapped_kind = "function"
                    break

        text = source_bytes[child.start_byte : child.end_byte].decode("utf-8", errors="replace")
        symbols.append(
            ParsedSymbol(
                name=symbol_name,
                symbol_type=mapped_kind,
                start_line=child.start_point[0] + 1,
                end_line=child.end_point[0] + 1,
                text=text,
            )
        )

    return symbols
