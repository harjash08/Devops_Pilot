"""Integration tests for supplementary FastAPI health, readiness, and indexing endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.dependencies import get_auth_context
from app.core.config import Settings
from app.main import create_app
from app.security.authentication import AuthContext
from app.services.container import ServiceContainer


def test_health_and_ready_endpoints(test_settings: Settings, container: ServiceContainer) -> None:
    app = create_app(test_settings, container=container, init_db=False)
    with TestClient(app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_ready = client.get("/ready")
        assert r_ready.status_code == 200
        assert r_ready.json()["database"] == "ok"


def test_index_and_status_endpoints(
    test_settings: Settings,
    container: ServiceContainer,
) -> None:
    app = create_app(test_settings, container=container, init_db=False)

    # Simulate an authenticated user for this integration test.
    app.dependency_overrides[get_auth_context] = lambda: AuthContext(
        user_id="test-user",
        github_login="test-user",
        scopes=frozenset({"read", "write"}),
    )

    with TestClient(app) as client:
        r_idx = client.post(
            "/repositories/index",
            json={"repository": "acme/demo-app"},
        )
        assert r_idx.status_code == 200

        body = r_idx.json()
        assert body["status"] == "completed"
        assert body["files_indexed"] == 3

        r_status = client.get("/repositories/acme/demo-app/index-status")
        assert r_status.status_code == 200
        assert r_status.json()["latest_job"]["status"] == "completed"

        r_denied = client.post(
            "/repositories/index",
            json={"repository": "other/blocked-repo"},
        )
        assert r_denied.status_code == 403
