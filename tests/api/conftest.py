"""Pytest configuration and shared TestClient fixtures for privacy-core API tests."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
API_ROOT = REPO_ROOT / "apps" / "api"

if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

from app.core.config import Settings
from app.main import create_app


@pytest.fixture
def api_settings() -> Settings:
    return Settings(
        environment="dev",
        enable_dev_spike_bridge=True,
        allow_dev_header_auth=False,
        storage_backend="memory",
        job_dispatcher_backend="memory",
        kms_provider="local",
        region="ap-south-1",
    )


@pytest.fixture
def client(api_settings: Settings) -> TestClient:
    app = create_app(api_settings)
    with TestClient(app) as tc:
        yield tc


def register_login_and_create_org(
    client: TestClient,
    *,
    email: str = "qa.owner@example.com",
    password: str = "SynthStrongPass!2026",
    org_name: str = "QA Synthetic Org",
) -> dict[str, Any]:
    """Register user, login, create organization, and return auth headers + IDs."""
    r_reg = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r_reg.status_code == 201, r_reg.text

    r_login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r_login.status_code == 200, r_login.text
    token = r_login.json()["access_token"]

    r_org = client.post(
        "/api/v1/orgs",
        json={"name": org_name, "region": "blr1"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r_org.status_code == 201, r_org.text
    org_id = r_org.json()["id"]

    # Re-login scoped to the newly created org so JWT carries org_id & owner role
    r_login2 = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password, "org_id": org_id},
    )
    assert r_login2.status_code == 200, r_login2.text
    org_token = r_login2.json()["access_token"]

    # Enroll + verify TOTP MFA so owner satisfies MFA-required routes if needed
    import pyotp

    r_mfa_enroll = client.post(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {org_token}", "X-Org-ID": org_id},
    )
    if r_mfa_enroll.status_code == 200:
        secret = r_mfa_enroll.json()["secret"]
        code = pyotp.TOTP(secret).now()
        r_mfa_verify = client.post(
            "/api/v1/auth/mfa/verify",
            json={"totp_code": code},
            headers={"Authorization": f"Bearer {org_token}", "X-Org-ID": org_id},
        )
        assert r_mfa_verify.status_code == 200, r_mfa_verify.text
        org_token = r_mfa_verify.json()["access_token"]

    return {
        "org_id": org_id,
        "user_id": r_reg.json()["user_id"],
        "token": org_token,
        "headers": {
            "Authorization": f"Bearer {org_token}",
            "X-Org-ID": org_id,
        },
    }
