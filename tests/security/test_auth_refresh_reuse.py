"""Negative security tests for refresh token family reuse revocation, JWT tampering, MFA enforcement, and rate limiting."""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from tests.security.conftest import API_ROOT, ensure_sys_path

ensure_sys_path(API_ROOT)

from app.auth.exceptions import AuthError
from app.auth.passwords import PasswordService
from app.auth.rate_limit import LoginRateLimiter
from app.auth.router import build_principal_resolver, create_auth_router
from app.auth.service import AuthService
from app.auth.tokens import AuthConfig, TokenService
from app.tenancy.rbac import Role
from app.tenancy.schemas import OrganizationCreate
from app.tenancy.service import TenancyService


def _build_test_auth_app() -> tuple[FastAPI, AuthService, TenancyService]:
    tenancy = TenancyService()
    auth = AuthService(
        tenancy_service=tenancy,
        token_service=TokenService(AuthConfig(cookie_secure=False)),
        require_verified_email=True,
    )
    app = FastAPI()

    @app.exception_handler(AuthError)
    def _handle_auth_err(request: Request, exc: AuthError) -> JSONResponse:
        resp = JSONResponse(
            status_code=exc.status_code,
            content=exc.to_envelope("req-test"),
            headers=exc.headers,
        )
        if exc.clear_refresh_cookie:
            resp.delete_cookie(
                key=auth.config.refresh_cookie_name,
                path=auth.config.refresh_cookie_path,
            )
        return resp

    router = create_auth_router(auth)
    app.include_router(router, prefix="/api/v1")

    resolver = build_principal_resolver(auth)

    @app.get("/api/v1/protected-ping")
    def protected_ping(request: Request) -> dict[str, str]:
        principal = resolver(request)
        return {"user_id": str(principal.user_id)}

    return app, auth, tenancy


def test_refresh_token_reuse_revokes_entire_family_via_http_and_service() -> None:
    """Replaying a rotated refresh token must return 401 AUTH_REFRESH_REUSE_DETECTED and revoke the latest token too."""
    app, auth, _ = _build_test_auth_app()
    client = TestClient(app)

    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "member.reuse@example.in", "password": "StrongPassword!1234"},
    )
    assert reg.status_code == 201
    verify_token = auth.email_sender.sent[-1]["token"]
    assert client.post("/api/v1/auth/verify-email", json={"token": verify_token}).status_code == 200

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "member.reuse@example.in", "password": "StrongPassword!1234"},
    )
    assert login_resp.status_code == 200
    r1 = login_resp.cookies.get(auth.config.refresh_cookie_name)
    assert r1

    # Legitimate rotation: R1 -> R2
    rot1 = client.post(
        "/api/v1/auth/refresh",
        cookies={auth.config.refresh_cookie_name: r1},
    )
    assert rot1.status_code == 200
    r2 = rot1.cookies.get(auth.config.refresh_cookie_name)
    assert r2 and r2 != r1

    # Attacker replays stale R1 -> must detect reuse and revoke entire family
    replay = client.post(
        "/api/v1/auth/refresh",
        cookies={auth.config.refresh_cookie_name: r1},
    )
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "AUTH_REFRESH_REUSE_DETECTED"

    # Victim's legitimate R2 must now ALSO be rejected because family is revoked
    victim_next = client.post(
        "/api/v1/auth/refresh",
        cookies={auth.config.refresh_cookie_name: r2},
    )
    assert victim_next.status_code == 401
    assert victim_next.json()["error"]["code"] == "AUTH_REFRESH_REUSE_DETECTED"


def test_jwt_alg_none_wrong_secret_expired_and_wrong_token_type_rejected() -> None:
    """Reject alg=none, forged signature, expired JWT, and email-verification JWT used as Bearer."""
    tokens = TokenService(AuthConfig())
    user_id = uuid.uuid4()

    # 1. alg=none unsigned token
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "sub": str(user_id),
                "iss": tokens.config.jwt_issuer,
                "aud": tokens.config.jwt_audience,
                "iat": 1700000000,
                "nbf": 1700000000,
                "exp": 9999999999,
                "jti": str(uuid.uuid4()),
                "token_type": "access",
            }
        ).encode()
    ).rstrip(b"=")
    alg_none_jwt = f"{header.decode()}.{payload.decode()}."
    with pytest.raises(AuthError) as exc1:
        tokens.decode_access_token(alg_none_jwt)
    assert exc1.value.code == "AUTH_INVALID_ACCESS_TOKEN"

    # 2. Signed with a different secret
    attacker_tokens = TokenService(AuthConfig(jwt_secret="attacker-secret-key-at-least-32-bytes-long!"))
    forged_jwt, _ = attacker_tokens.issue_access_token(
        user_id=user_id,
        email="x@example.in",
        org_id=None,
        role=Role.OWNER,
        mfa_enabled=True,
        mfa_verified=True,
    )
    with pytest.raises(AuthError):
        tokens.decode_access_token(forged_jwt)

    # 3. Expired token
    past = datetime.now(UTC) - timedelta(hours=1)
    expired_jwt, _ = tokens.issue_access_token(
        user_id=user_id,
        email="x@example.in",
        org_id=None,
        role=Role.MEMBER,
        mfa_enabled=False,
        mfa_verified=False,
        now=past,
    )
    with pytest.raises(AuthError):
        tokens.decode_access_token(expired_jwt)

    # 4. Email verification JWT presented as access token
    email_jwt = tokens.issue_email_verification_token(user_id=user_id, email="x@example.in")
    with pytest.raises(AuthError):
        tokens.decode_access_token(email_jwt)


def test_privileged_owner_requires_totp_mfa_and_blocks_totp_replay() -> None:
    """Owner without MFA gets enrollment-only scope (no refresh cookie, blocked on workspace routes); TOTP replay blocked."""
    app, auth, tenancy = _build_test_auth_app()
    client = TestClient(app)

    reg = auth.register(email="owner.mfa@example.in", password="OwnerStrongPassword!123")
    auth.verify_email(token=auth.email_sender.sent[-1]["token"])
    tenancy.create_organization(
        creator_user_id=reg.user_id,
        creator_email="owner.mfa@example.in",
        creator_mfa_enabled=False,
        payload=OrganizationCreate(name="MFA Enforced Org"),
    )

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "owner.mfa@example.in", "password": "OwnerStrongPassword!123"},
    )
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body["mfa_enrollment_required"] is True
    assert auth.config.refresh_cookie_name not in login_resp.cookies

    enroll_token = body["access_token"]
    # Restricted mfa_enroll token must be blocked on normal workspace routes
    blocked = client.get(
        "/api/v1/protected-ping",
        headers={"Authorization": f"Bearer {enroll_token}"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "AUTH_MFA_ENROLLMENT_REQUIRED"

    # Complete TOTP enrollment
    enroll = client.post(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {enroll_token}"},
    )
    assert enroll.status_code == 200
    secret = enroll.json()["secret"]
    fixed_now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    code = pyotp.TOTP(secret).at(fixed_now)

    _, _ = auth.verify_mfa_enrollment(
        claims=auth.tokens.decode_access_token(enroll_token),
        totp_code=code,
        now=fixed_now,
    )

    # Replaying the exact same TOTP code in the same 30s window must fail
    with pytest.raises(AuthError) as exc_replay:
        auth.login(
            email="owner.mfa@example.in",
            password="OwnerStrongPassword!123",
            totp_code=code,
            now=fixed_now,
        )
    assert exc_replay.value.code == "AUTH_MFA_INVALID"


def test_login_rate_limiter_5_in_15m_and_weak_password_rejected() -> None:
    """5 failed login attempts trigger 429 AUTH_RATE_LIMITED with Retry-After; <12 char passwords rejected."""
    now_t = [1000.0]
    limiter = LoginRateLimiter(max_attempts=5, window_seconds=15 * 60, clock=lambda: now_t[0])
    pw_svc = PasswordService()
    auth = AuthService(rate_limiter=limiter, password_service=pw_svc, require_verified_email=False)

    for weak in ("short", "12345678901", "            "):
        with pytest.raises(AuthError) as exc_pw:
            auth.register(email="weak@example.in", password=weak)
        assert exc_pw.value.code == "AUTH_WEAK_PASSWORD"

    auth.register(email="target@example.in", password="ValidLongPassword!2026")
    for _ in range(5):
        with pytest.raises(AuthError) as exc_bad:
            auth.login(
                email="target@example.in",
                password="WrongPassword!2026",
                client_ip="203.0.113.10",
            )
        assert exc_bad.value.code == "AUTH_INVALID_CREDENTIALS"

    # 6th attempt must be rate limited (429 + Retry-After)
    with pytest.raises(AuthError) as exc_429:
        auth.login(
            email="target@example.in",
            password="ValidLongPassword!2026",
            client_ip="203.0.113.10",
        )
    assert exc_429.value.status_code == 429
    assert exc_429.value.code == "AUTH_RATE_LIMITED"
    assert int(exc_429.value.headers["Retry-After"]) >= 1


def test_production_startup_fails_closed_on_dev_secrets() -> None:
    """create_app must fail closed in staging/production when default dev secrets are present."""
    from app.core.config import Settings
    from app.main import create_app

    with pytest.raises(RuntimeError, match="JWT signing key"):
        create_app(Settings(environment="production", jwt_secret_key="dev-only-insecure-secret-change-in-production-32bytes!"))
    with pytest.raises(RuntimeError, match="HMAC secret key"):
        create_app(Settings(environment="staging", jwt_secret_key="prod-grade-jwt-secret-key-at-least-32-bytes!", hmac_secret_key="dev-only-change-in-production-hmac-secret-32b"))
