# DevOpsPilot – Cross-Platform AI Developer Assistant MCP Server

DevOpsPilot is a provider-independent [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server written in Python 3.12+. It gives MCP-compatible AI clients (Claude Desktop, Cursor, Gemini-based clients, etc.) authorized access to GitHub repositories, syntax-aware code indexing, hybrid RAG code search, context-aware file explanations, structured pull request reviews, and secret-redacted CI/CD failure diagnosis.

> **Scope:** This repository implements the **MVP foundation** defined in the DevOpsPilot specification: all 8 MVP tools, read-only MCP resources, reusable MCP prompts, PostgreSQL + `pgvector` schema with Alembic migrations, Tree-sitter parsing, hybrid BM25 + vector search (RRF), Gemini LLM adapter behind a provider-independent interface, security guards, Docker Compose setup, and an automated test suite.

## Architecture

```text
DevOpsPilot/
├── app/
│   ├── main.py                      # Supplementary FastAPI management app (/health, /ready, /auth, /repositories)
│   ├── api/                         # FastAPI dependencies and routes
│   ├── mcp_server/                  # Primary product: FastMCP server (STDIO & Streamable HTTP)
│   │   ├── server.py                # Server factory & CLI entrypoint
│   │   ├── tools/                   # 8 MVP tools with telemetry & safe error handling
│   │   ├── resources/               # Read-only devopspilot:// repository resources
│   │   └── prompts/                 # Reusable developer workflow prompts
│   ├── services/                    # Business logic & ServiceContainer DI
│   ├── rag/                         # Tree-sitter parser, symbol chunker, embeddings, BM25+vector RRF search
│   ├── integrations/
│   │   ├── github/                  # Async HTTPX GitHub REST API clients (repos, PRs, Actions)
│   │   └── llm/                     # Provider-independent LLMProvider interface + Gemini & mock adapters
│   ├── database/                    # SQLAlchemy ORM (PostgreSQL + pgvector, SQLite test fallback) & store
│   ├── security/                    # Redaction, path/SSRF validation, Fernet encryption, auth, approvals
│   ├── schemas/                     # Shared Pydantic v2 schemas
│   └── core/                        # Settings, stderr-only structlog logging, domain exceptions
├── migrations/                      # Alembic migrations (0001_initial_schema)
├── examples/                        # MCP STDIO and Streamable HTTP client configs
├── tests/                           # Unit, security, MCP server, and FastAPI integration tests
├── Dockerfile
└── docker-compose.yml               # pgvector/pgvector:pg16 + API + MCP HTTP services
```

## Implemented MCP Capabilities

### MVP Tools (8)

| Tool | Purpose |
|------|---------|
| `list_repositories` | List GitHub repositories accessible to the configured identity (filtered by allowlist if set). |
| `get_repository_structure` | Retrieve a bounded file tree excluding noisy directories (`.git`, `node_modules`, `.venv`, etc.). |
| `get_file_content` | Read permitted UTF-8 files with path-traversal blocking, sensitive-file blocking, and secret redaction. |
| `index_repository` | Fetch repository files under size/count limits, parse with Tree-sitter, embed, and store commit-aware chunks. |
| `search_code` | Hybrid BM25 keyword + vector similarity search fused via Reciprocal Rank Fusion (RRF). |
| `explain_file` | Explain a file using Tree-sitter symbols, related indexed code chunks, and the active LLM provider. |
| `review_pull_request` | Read-only PR review combining deterministic static diff checks (`static_analysis`) with structured LLM findings (`llm_hypothesis`). |
| `analyze_ci_failure` | Diagnose failed GitHub Actions runs using job/step metadata and secret-redacted log excerpts. |

### Resources (`devopspilot://`)
- `devopspilot://repositories`
- `devopspilot://repository/{owner}/{repo}`
- `devopspilot://repository/{owner}/{repo}/structure`
- `devopspilot://repository/{owner}/{repo}/readme`
- `devopspilot://repository/{owner}/{repo}/branches`
- `devopspilot://repository/{owner}/{repo}/commits`
- `devopspilot://repository/{owner}/{repo}/issues`
- `devopspilot://repository/{owner}/{repo}/pull-requests`

### Prompts
- `review_repository`, `review_pull_request`, `debug_ci_failure`, `explain_codebase`, `generate_unit_tests`, `security_audit`

## Security Safeguards

- **STDIO safety:** All structured logs (`structlog`) emit exclusively to `stderr` so `stdout` stays reserved for MCP protocol frames.
- **Secret redaction:** GitHub tokens, Google/OpenAI/Anthropic keys, AWS keys, private key blocks, URL credentials, and `TOKEN`/`PASSWORD` assignments are scrubbed from logs, file responses, PR diffs, and CI logs.
- **Sensitive files blocked:** Direct reads and indexing skip `.env*` (except `.env.example`), private keys (`.pem`, `.key`, `id_rsa`), and credential files.
- **Validation & SSRF:** Rejects path traversal (`..`), absolute paths, null bytes, malformed git refs, metadata hosts, and private IP targets.
- **Prompt injection defense:** Repository code, PR bodies, and CI logs are wrapped in explicit untrusted-data tags with system instructions directing the LLM to treat them strictly as data.
- **Approval gate:** `ApprovalManager` enforces explicit user approval before future write operations can execute.

## Quick Start

### 1. Local Python Setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# Edit .env with your GITHUB_TOKEN and GEMINI_API_KEY (or ALLOW_MOCK_LLM=true for offline testing)
```

### 2. Run the MCP Server (STDIO)

```bash
python -m app.mcp_server.server --transport stdio
```

See [examples/mcp_client_stdio.json](examples/mcp_client_stdio.json) and [examples/mcp_client_http.json](examples/mcp_client_http.json) for client configuration templates.

### 3. Run with Docker Compose (PostgreSQL + pgvector)

```bash
docker compose up --build
```

Run Alembic migrations against PostgreSQL:

```bash
alembic upgrade head
```

### 4. Run Tests and Quality Checks

```bash
pytest
ruff check app tests
bandit -r app -ll
```

## Roadmap (Next Increments)

- Full GitHub OAuth callback flow & encrypted token persistence
- Additional LLM adapters (OpenAI, Anthropic, LiteLLM)
- Incremental commit-diff indexing and optional cross-encoder reranking
- Dedicated dependency/vulnerability scanning (OSV.dev, `pip-audit`)
- Unit test generation & approval-gated GitHub write automation tools
- AI evaluation dataset measuring Recall@K, MRR, and PR review precision/recall
