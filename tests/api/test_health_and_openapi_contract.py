"""Tests for health/readiness probes, RFC 9457 error envelopes, and OpenAPI contract parity."""

from __future__ import annotations

from pathlib import Path

import yaml
from app.core.config import Settings
from app.main import create_app
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_healthz_and_readyz_and_request_id(client: TestClient) -> None:
    r_health = client.get("/healthz", headers={"X-Request-ID": "req-qa-123"})
    assert r_health.status_code == 200
    assert r_health.headers.get("X-Request-ID") == "req-qa-123"
    assert r_health.json()["status"] == "ok"

    r_ready = client.get("/api/v1/readyz")
    assert r_ready.status_code == 200
    assert r_ready.json()["status"] == "ready"
    assert r_ready.json()["checks"] == {"postgres": True, "storage": True, "kms": True}


def test_readyz_503_rfc9457_error_envelope(api_settings: Settings) -> None:
    app = create_app(api_settings, db_health_check=lambda: False)
    with TestClient(app) as tc:
        resp = tc.get("/api/v1/readyz", headers={"X-Request-ID": "req-down-503"})
        assert resp.status_code == 503
        body = resp.json()
        assert "error" in body
        assert body["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
        assert body["error"]["request_id"] == "req-down-503"
        assert body["error"]["details"]["checks"]["postgres"] is False


def test_all_openapi_contract_paths_are_mounted(client: TestClient) -> None:
    spec = yaml.safe_load((REPO_ROOT / "contracts" / "openapi.yaml").read_text(encoding="utf-8"))
    app_schema = client.get("/openapi.json").json()
    mounted_paths = set(app_schema["paths"].keys())

    for rel_path, methods in spec["paths"].items():
        full_path = f"/api/v1{rel_path}"
        assert full_path in mounted_paths, f"Missing OpenAPI contract path: {full_path}"
        for method in methods:
            assert method.lower() in app_schema["paths"][full_path], (
                f"Missing method {method.upper()} on {full_path}"
            )
