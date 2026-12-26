"""End-to-end MCP server tests covering tool discovery, all 8 MVP tools, resources, and prompts."""

from __future__ import annotations

import json
from unittest.mock import patch

from app.core.config import Settings
from app.mcp_server.server import create_mcp_server
from app.services.container import ServiceContainer
from tests.conftest import parse_tool_result


async def test_mcp_discovers_all_mvp_tools_resources_and_prompts(
    test_settings: Settings, container: ServiceContainer
) -> None:
    mcp = create_mcp_server(test_settings, container=container, init_db=False)

    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}

    expected_tools = {
        "list_repositories",
        "get_repository_structure",
        "get_file_content",
        "index_repository",
        "search_code",
        "explain_file",
        "review_pull_request",
        "analyze_ci_failure",
    }

    assert expected_tools.issubset(tool_names)

    prompts = await mcp.list_prompts()
    assert {"review_repository", "review_pull_request", "debug_ci_failure"}.issubset(
        {p.name for p in prompts}
    )

    resources = await mcp.list_resources()
    assert any(str(r.uri) == "devopspilot://repositories" for r in resources)

    templates = await mcp.list_resource_templates()
    assert len(templates) >= 6


async def test_all_eight_mvp_tools_end_to_end(
    test_settings: Settings, container: ServiceContainer
) -> None:
    mcp = create_mcp_server(test_settings, container=container, init_db=False)

    # Simulate an authenticated MCP user for this test only.
    mock_token = type(
        "MockAccessToken",
        (),
        {"subject": "local-dev"},
    )()

    with (
        patch(
            "app.mcp_server.tools.get_access_token",
            return_value=mock_token,
        ),
        patch(
            "app.mcp_server.tools._build_user_container",
            return_value=container,
        ),
    ):
        # 1. list_repositories (respects allowlist)
        repos_res = parse_tool_result(await mcp.call_tool("list_repositories", {}))
        assert repos_res["ok"] is True
        assert [r["full_name"] for r in repos_res["data"]] == ["acme/demo-app"]

        # Unauthorized repo rejected
        denied = parse_tool_result(
            await mcp.call_tool(
                "get_repository_structure",
                {"repository": "other/blocked-repo"},
            )
        )
        assert denied["ok"] is False
        assert denied["error"]["code"] == "authorization_error"

        # 2. get_repository_structure (excludes node_modules)
        struct_res = parse_tool_result(
            await mcp.call_tool(
                "get_repository_structure",
                {"repository": "acme/demo-app"},
            )
        )
        assert struct_res["ok"] is True
        paths = [e["path"] for e in struct_res["data"]["entries"]]
        assert "auth.py" in paths
        assert "node_modules/pkg/index.js" not in paths

        # 3. get_file_content (blocks .env, redacts secrets in README.md)
        blocked_file = parse_tool_result(
            await mcp.call_tool(
                "get_file_content",
                {"repository": "acme/demo-app", "path": ".env"},
            )
        )
        assert blocked_file["ok"] is False
        assert blocked_file["error"]["code"] == "authorization_error"

        readme_res = parse_tool_result(
            await mcp.call_tool(
                "get_file_content",
                {"repository": "acme/demo-app", "path": "README.md"},
            )
        )
        assert readme_res["ok"] is True
        assert readme_res["data"]["redacted"] is True
        assert "AIzaSyDummySecretValue" not in readme_res["data"]["content"]

        # 4. index_repository
        idx_res = parse_tool_result(
            await mcp.call_tool(
                "index_repository",
                {"repository": "acme/demo-app"},
            )
        )
        assert idx_res["ok"] is True
        assert idx_res["data"]["status"] == "completed"
        assert idx_res["data"]["files_indexed"] == 3
        assert idx_res["data"]["chunks_created"] >= 3

        # 5. search_code (hybrid BM25 + vector)
        search_res = parse_tool_result(
            await mcp.call_tool(
                "search_code",
                {
                    "repository": "acme/demo-app",
                    "query": "verify_user_token jwt",
                },
            )
        )
        assert search_res["ok"] is True
        assert search_res["data"]["total_results"] >= 1
        assert search_res["data"]["results"][0]["file_path"] == "auth.py"

        # 6. explain_file
        explain_res = parse_tool_result(
            await mcp.call_tool(
                "explain_file",
                {"repository": "acme/demo-app", "path": "auth.py"},
            )
        )
        assert explain_res["ok"] is True
        assert explain_res["data"]["language"] == "python"
        assert any("verify_user_token" in symbol for symbol in explain_res["data"]["key_symbols"])

        # 7. review_pull_request
        pr_res = parse_tool_result(
            await mcp.call_tool(
                "review_pull_request",
                {"repository": "acme/demo-app", "pull_number": 7},
            )
        )
        assert pr_res["ok"] is True
        assert pr_res["data"]["static_findings_count"] >= 2
        assert pr_res["data"]["risk_level"] in {"high", "critical"}
        assert all(
            finding["source"] in {"static_analysis", "llm_hypothesis"}
            for finding in pr_res["data"]["findings"]
        )

        # 8. analyze_ci_failure
        ci_res = parse_tool_result(
            await mcp.call_tool(
                "analyze_ci_failure",
                {"repository": "acme/demo-app", "run_id": 42},
            )
        )
        assert ci_res["ok"] is True
        assert "test" in ci_res["data"]["failed_jobs"]
        assert "test -> Run pytest" in ci_res["data"]["failed_steps"]
        assert ci_res["data"]["secrets_redacted"] is True

        serialized_ci = json.dumps(ci_res["data"])
        assert "ghp_1234567890" not in serialized_ci


async def test_mcp_resource_read(test_settings: Settings, container: ServiceContainer) -> None:
    mcp = create_mcp_server(test_settings, container=container, init_db=False)

    contents = await mcp.read_resource("devopspilot://repositories")
    data = json.loads(contents[0].content)

    assert isinstance(data, list)
    assert data[0]["full_name"] == "acme/demo-app"
