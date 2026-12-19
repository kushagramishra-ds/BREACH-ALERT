"""Backend smoke tests for Milestone 3: app creation, health, and schema validation."""

import sys
from pathlib import Path

# Ensure project root on sys.path for imports
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app


@pytest.fixture
def client():
    # Context manager runs the lifespan, which seeds fixture data.
    with TestClient(create_app()) as c:
        yield c


def test_health_endpoint(client: TestClient):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "env" in data


def test_ready_endpoint(client: TestClient):
    resp = client.get("/ready")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ready"


def test_api_v1_health(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"


def test_account_endpoint(client: TestClient):
    resp = client.get("/api/v1/account")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == "u_dev"
    assert data["email"] == "dev@example.test"
    assert data["plan"] in ("free", "family")
    assert "plan_entitlements" in data
    assert "watch_count" in data


def test_plan_endpoint(client: TestClient):
    resp = client.get("/api/v1/plan")
    assert resp.status_code == 200
    data = resp.json()
    assert data["plan"] in ("free", "family")
    assert "plan_entitlements" in data


def test_watches_list(client: TestClient):
    resp = client.get("/api/v1/watches")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    # Fixture seeds 2 watches (alex verified, sam unverified)
    assert len(data["items"]) == 2
    for item in data["items"]:
        assert "id" in item
        assert "email" in item
        assert "verified" in item
        # emails should be masked in list view
        assert "***" in item["email"]


def test_create_watch_free_limit(client: TestClient):
    # Fixture seeds 2 watches; Free plan allows 1, so a new watch is rejected.
    resp = client.post("/api/v1/watches", json={"email": "newuser@example.test"})
    assert resp.status_code == 403
    assert resp.json()["error_type"] == "plan-limit-exceeded"


def test_create_watch_family_plan(client: TestClient):
    client.post("/api/v1/plan/switch", json={"plan": "family"})
    resp = client.post("/api/v1/watches", json={"email": "newuser@example.test"})
    assert resp.status_code == 201
    data = resp.json()
    assert "id" in data
    assert data["email"] == "newuser@example.test"
    assert data["verified"] is False
    assert "created_at" in data


def test_create_watch_duplicate_rejected(client: TestClient):
    resp = client.post("/api/v1/watches", json={"email": "alex@example.test"})
    assert resp.status_code == 409
    data = resp.json()
    assert data["error_type"] == "conflict"


def test_create_watch_invalid_email(client: TestClient):
    resp = client.post("/api/v1/watches", json={"email": "not-an-email"})
    assert resp.status_code == 422
    data = resp.json()
    assert data["error_type"] == "validation-error"


def test_plan_switch_local_dev(client: TestClient):
    # Should work in dev env
    resp = client.post("/api/v1/plan/switch", json={"plan": "family"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["plan"] == "family"
    assert data["plan_entitlements"]["max_watches"] == 5


def test_exposures_list(client: TestClient):
    resp = client.get("/api/v1/exposures")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    # May be empty or seeded depending on scan runs
    for item in data["items"]:
        assert "watch_id" in item
        assert "breach_name" in item
        assert "first_seen_at" in item


def test_notifications_list(client: TestClient):
    resp = client.get("/api/v1/notifications")
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert isinstance(data["items"], list)


def test_auth_stub_endpoints_return_501(client: TestClient):
    for endpoint in ("/api/v1/auth/register", "/api/v1/auth/login", "/api/v1/auth/logout"):
        resp = client.post(endpoint, json={})
        assert resp.status_code == 501
        data = resp.json()
        assert data["error_type"] == "not-implemented"


def test_verification_stub_endpoints_return_501(client: TestClient):
    for endpoint in ("/api/v1/watches/a1/verify", "/api/v1/watches/a1/resend-verification"):
        resp = client.post(endpoint)
        assert resp.status_code == 501
        data = resp.json()
        assert data["error_type"] == "not-implemented"


def test_account_delete_stub_returns_501(client: TestClient):
    resp = client.delete("/api/v1/account")
    assert resp.status_code == 501
    data = resp.json()
    assert data["error_type"] == "not-implemented"
