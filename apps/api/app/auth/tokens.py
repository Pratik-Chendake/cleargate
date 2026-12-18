"""JWT access tokens (15m TTL), email verification tokens, and refresh token helpers."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

import jwt
from jwt import InvalidTokenError

from app.auth.exceptions import AuthError
from app.tenancy.rbac import Role

ACCESS_TOKEN_TTL_MINUTES = 15
REFRESH_TOKEN_TTL_DAYS = 7
EMAIL_VERIFY_TTL_HOURS = 24
ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512", "RS256", "EdDSA"})


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """Configuration for JWT signing and HttpOnly refresh cookies."""

    jwt_secret: str = "dev-only-insecure-secret-change-in-production-32bytes!"
    jwt_private_key: str | None = None
    jwt_public_key: str | None = None
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "privacy-core"
    jwt_audience: str = "privacy-workspace-api"
    access_token_ttl_minutes: int = ACCESS_TOKEN_TTL_MINUTES
    refresh_token_ttl_days: int = REFRESH_TOKEN_TTL_DAYS
    email_verify_ttl_hours: int = EMAIL_VERIFY_TTL_HOURS
    refresh_cookie_name: str = "pw_refresh_token"
    refresh_cookie_path: str = "/api/v1/auth"
    cookie_secure: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "strict"
    cookie_domain: str | None = None

    def __post_init__(self) -> None:
        if self.jwt_algorithm not in ALLOWED_JWT_ALGORITHMS:
            raise ValueError(f"Unsupported or insecure JWT algorithm: {self.jwt_algorithm}")
        if self.jwt_algorithm.startswith("HS"):
            if len(self.jwt_secret.encode("utf-8")) < 32:
                raise ValueError("HMAC JWT secret must be at least 32 bytes.")
        else:
            if not self.jwt_private_key or not self.jwt_public_key:
                raise ValueError(
                    f"Asymmetric JWT algorithm '{self.jwt_algorithm}' requires jwt_private_key and jwt_public_key."
                )
        if self.access_token_ttl_minutes <= 0 or self.access_token_ttl_minutes > 15:
            raise ValueError("Access token TTL must be between 1 and 15 minutes.")

    @property
    def signing_key(self) -> str:
        if self.jwt_algorithm.startswith("HS"):
            return self.jwt_secret
        assert self.jwt_private_key is not None
        return self.jwt_private_key

    @property
    def verification_key(self) -> str:
        if self.jwt_algorithm.startswith("HS"):
            return self.jwt_secret
        assert self.jwt_public_key is not None
        return self.jwt_public_key


@dataclass(frozen=True, slots=True)
class AccessTokenClaims:
    """Validated claims parsed from an access JWT."""

    user_id: UUID
    email: str
    org_id: UUID | None
    role: Role | None
    mfa_enabled: bool
    mfa_verified: bool
    scope: Literal["full", "mfa_enroll"]
    jti: str
    issued_at: datetime
    expires_at: datetime


class TokenService:
    """Issues and validates short-lived JWTs and opaque refresh tokens."""

    def __init__(self, config: AuthConfig | None = None) -> None:
        self.config = config or AuthConfig()

    def issue_access_token(
        self,
        *,
        user_id: UUID,
        email: str,
        org_id: UUID | None,
        role: Role | None,
        mfa_enabled: bool,
        mfa_verified: bool,
        scope: Literal["full", "mfa_enroll"] = "full",
        now: datetime | None = None,
    ) -> tuple[str, AccessTokenClaims]:
        issued_at = now or datetime.now(UTC)
        expires_at = issued_at + timedelta(minutes=self.config.access_token_ttl_minutes)
        jti = str(uuid4())
        payload = {
            "sub": str(user_id),
            "email": email,
            "org_id": str(org_id) if org_id is not None else None,
            "role": role.value if role is not None else None,
            "mfa_enabled": mfa_enabled,
            "mfa_verified": mfa_verified,
            "scope": scope,
            "token_type": "access",
            "jti": jti,
            "iss": self.config.jwt_issuer,
            "aud": self.config.jwt_audience,
            "iat": int(issued_at.timestamp()),
            "nbf": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
        }
        encoded = jwt.encode(
            payload,
            self.config.signing_key,
            algorithm=self.config.jwt_algorithm,
        )
        claims = AccessTokenClaims(
            user_id=user_id,
            email=email,
            org_id=org_id,
            role=role,
            mfa_enabled=mfa_enabled,
            mfa_verified=mfa_verified,
            scope=scope,
            jti=jti,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        return encoded, claims

    def decode_access_token(self, token: str) -> AccessTokenClaims:
        try:
            payload = jwt.decode(
                token,
                self.config.verification_key,
                algorithms=[self.config.jwt_algorithm],
                issuer=self.config.jwt_issuer,
                audience=self.config.jwt_audience,
                options={
                    "require": ["sub", "exp", "iat", "nbf", "jti", "iss", "aud"],
                },
            )
        except InvalidTokenError as exc:
            raise AuthError(
                "Invalid or expired access token.",
                code="AUTH_INVALID_ACCESS_TOKEN",
                status_code=401,
            ) from exc

        if payload.get("token_type") != "access":
            raise AuthError(
                "Unexpected token type.",
                code="AUTH_INVALID_ACCESS_TOKEN",
                status_code=401,
            )

        try:
            user_id = UUID(str(payload["sub"]))
            raw_org = payload.get("org_id")
            org_id = UUID(str(raw_org)) if raw_org else None
            raw_role = payload.get("role")
            role = Role(str(raw_role)) if raw_role else None
            scope_val = payload.get("scope", "full")
            if scope_val not in ("full", "mfa_enroll"):
                raise ValueError("Invalid scope")
            return AccessTokenClaims(
                user_id=user_id,
                email=str(payload.get("email", "")),
                org_id=org_id,
                role=role,
                mfa_enabled=bool(payload.get("mfa_enabled", False)),
                mfa_verified=bool(payload.get("mfa_verified", False)),
                scope=scope_val,
                jti=str(payload["jti"]),
                issued_at=datetime.fromtimestamp(int(payload["iat"]), tz=UTC),
                expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise AuthError(
                "Malformed access token claims.",
                code="AUTH_INVALID_ACCESS_TOKEN",
                status_code=401,
            ) from exc

    def issue_email_verification_token(
        self,
        *,
        user_id: UUID,
        email: str,
        now: datetime | None = None,
    ) -> str:
        issued_at = now or datetime.now(UTC)
        expires_at = issued_at + timedelta(hours=self.config.email_verify_ttl_hours)
        payload = {
            "sub": str(user_id),
            "email": email.strip().lower(),
            "token_type": "email_verify",
            "jti": str(uuid4()),
            "iss": self.config.jwt_issuer,
            "aud": self.config.jwt_audience,
            "iat": int(issued_at.timestamp()),
            "nbf": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
        }
        return jwt.encode(
            payload,
            self.config.signing_key,
            algorithm=self.config.jwt_algorithm,
        )

    def verify_email_verification_token(self, token: str) -> tuple[UUID, str]:
        try:
            payload = jwt.decode(
                token,
                self.config.verification_key,
                algorithms=[self.config.jwt_algorithm],
                issuer=self.config.jwt_issuer,
                audience=self.config.jwt_audience,
                options={"require": ["sub", "exp", "jti", "iss", "aud"]},
            )
        except InvalidTokenError as exc:
            raise AuthError(
                "Invalid or expired email verification token.",
                code="AUTH_INVALID_EMAIL_TOKEN",
                status_code=400,
            ) from exc

        if payload.get("token_type") != "email_verify":
            raise AuthError(
                "Invalid email verification token type.",
                code="AUTH_INVALID_EMAIL_TOKEN",
                status_code=400,
            )
        try:
            return UUID(str(payload["sub"])), str(payload["email"]).strip().lower()
        except (ValueError, KeyError) as exc:
            raise AuthError(
                "Malformed email verification token.",
                code="AUTH_INVALID_EMAIL_TOKEN",
                status_code=400,
            ) from exc

    @staticmethod
    def generate_refresh_token() -> tuple[str, str]:
        """Generate ``(raw_opaque_token, sha256_hex_hash)``."""
        raw = secrets.token_urlsafe(48)
        return raw, TokenService.hash_refresh_token(raw)

    @staticmethod
    def hash_refresh_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
