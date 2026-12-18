"""Authentication service: registration, email verification, login, MFA, and refresh families."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable
from uuid import UUID, uuid4

import structlog

from app.auth.exceptions import AuthError
from app.auth.mfa import TOTPService
from app.auth.passwords import PasswordService
from app.auth.rate_limit import LoginRateLimiter
from app.auth.schemas import (
    MFAEnrollResponse,
    MFAVerifyResponse,
    RegisterResponse,
    TokenResponse,
    VerifyEmailResponse,
)
from app.auth.tokens import AccessTokenClaims, AuthConfig, TokenService
from app.tenancy.rbac import Role
from app.tenancy.service import TenancyService

logger = structlog.get_logger(__name__)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass
class UserRecord:
    id: UUID
    email: str
    password_hash: str
    email_verified: bool = False
    email_verified_at: datetime | None = None
    mfa_secret: str | None = None
    mfa_pending_secret: str | None = None
    mfa_enabled: bool = False
    last_used_totp_step: int | None = None
    status: str = "active"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class RefreshFamilyRecord:
    family_id: UUID
    user_id: UUID
    org_id: UUID | None
    mfa_verified: bool
    created_at: datetime
    revoked_at: datetime | None = None
    revocation_reason: str | None = None


@dataclass
class RefreshTokenRecord:
    id: UUID
    family_id: UUID
    user_id: UUID
    token_hash: str
    generation: int
    parent_id: UUID | None
    expires_at: datetime
    created_at: datetime
    used_at: datetime | None = None
    revoked_at: datetime | None = None


@runtime_checkable
class EmailVerificationSender(Protocol):
    """Outbox hook for verification emails without logging raw tokens."""

    def send_verification_email(self, *, user_id: UUID, email: str, raw_token: str) -> None: ...


class InMemoryEmailVerificationSender:
    """Test-friendly verification email outbox."""

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []

    def send_verification_email(self, *, user_id: UUID, email: str, raw_token: str) -> None:
        self.sent.append({"user_id": str(user_id), "email": email, "token": raw_token})


@runtime_checkable
class AuthRepository(Protocol):
    """Storage protocol for users and refresh-token rotation families."""

    def create_user(self, user: UserRecord) -> None: ...

    def get_user_by_id(self, user_id: UUID) -> UserRecord | None: ...

    def get_user_by_email(self, email: str) -> UserRecord | None: ...

    def update_user(self, user: UserRecord) -> None: ...

    def create_refresh_family(
        self, family: RefreshFamilyRecord, initial_token: RefreshTokenRecord
    ) -> None: ...

    def get_refresh_token_by_hash(self, token_hash: str) -> RefreshTokenRecord | None: ...

    def get_refresh_family(self, family_id: UUID) -> RefreshFamilyRecord | None: ...

    def rotate_refresh_token(
        self,
        *,
        current_token: RefreshTokenRecord,
        next_token: RefreshTokenRecord,
    ) -> None: ...

    def revoke_refresh_family(
        self, *, family_id: UUID, revoked_at: datetime, reason: str
    ) -> None: ...


class InMemoryAuthRepository:
    """Thread-safe/test in-memory repository for auth users and refresh token families."""

    def __init__(self) -> None:
        self._users_by_id: dict[UUID, UserRecord] = {}
        self._user_id_by_email: dict[str, UUID] = {}
        self._families: dict[UUID, RefreshFamilyRecord] = {}
        self._tokens_by_hash: dict[str, RefreshTokenRecord] = {}
        self._token_hashes_by_family: dict[UUID, list[str]] = {}

    def create_user(self, user: UserRecord) -> None:
        email_norm = user.email.strip().lower()
        if email_norm in self._user_id_by_email:
            raise AuthError(
                "An account with this email already exists.",
                code="AUTH_EMAIL_EXISTS",
                status_code=409,
            )
        self._users_by_id[user.id] = user
        self._user_id_by_email[email_norm] = user.id

    def get_user_by_id(self, user_id: UUID) -> UserRecord | None:
        return self._users_by_id.get(user_id)

    def get_user_by_email(self, email: str) -> UserRecord | None:
        uid = self._user_id_by_email.get(email.strip().lower())
        return self._users_by_id.get(uid) if uid else None

    def update_user(self, user: UserRecord) -> None:
        self._users_by_id[user.id] = user

    def create_refresh_family(
        self, family: RefreshFamilyRecord, initial_token: RefreshTokenRecord
    ) -> None:
        self._families[family.family_id] = family
        self._tokens_by_hash[initial_token.token_hash] = initial_token
        self._token_hashes_by_family.setdefault(family.family_id, []).append(
            initial_token.token_hash
        )

    def get_refresh_token_by_hash(self, token_hash: str) -> RefreshTokenRecord | None:
        return self._tokens_by_hash.get(token_hash)

    def get_refresh_family(self, family_id: UUID) -> RefreshFamilyRecord | None:
        return self._families.get(family_id)

    def rotate_refresh_token(
        self,
        *,
        current_token: RefreshTokenRecord,
        next_token: RefreshTokenRecord,
    ) -> None:
        self._tokens_by_hash[current_token.token_hash] = current_token
        self._tokens_by_hash[next_token.token_hash] = next_token
        self._token_hashes_by_family.setdefault(next_token.family_id, []).append(
            next_token.token_hash
        )

    def revoke_refresh_family(
        self, *, family_id: UUID, revoked_at: datetime, reason: str
    ) -> None:
        family = self._families.get(family_id)
        if family is not None and family.revoked_at is None:
            family.revoked_at = revoked_at
            family.revocation_reason = reason
        for token_hash in self._token_hashes_by_family.get(family_id, []):
            tok = self._tokens_by_hash.get(token_hash)
            if tok is not None and tok.revoked_at is None:
                tok.revoked_at = revoked_at


@dataclass(frozen=True, slots=True)
class LoginOutcome:
    """Result of login or refresh containing response payload and optional refresh cookie."""

    response: TokenResponse
    raw_refresh_token: str | None


class AuthService:
    """Orchestrates Argon2id auth, email verification, mandatory owner/admin MFA, and token families."""

    def __init__(
        self,
        *,
        repository: AuthRepository | None = None,
        tenancy_service: TenancyService | None = None,
        password_service: PasswordService | None = None,
        totp_service: TOTPService | None = None,
        token_service: TokenService | None = None,
        rate_limiter: LoginRateLimiter | None = None,
        email_sender: EmailVerificationSender | None = None,
        audit_hook: Callable[[str, dict[str, str]], None] | None = None,
        require_verified_email: bool = True,
    ) -> None:
        self.repo = repository or InMemoryAuthRepository()
        self.tenancy = tenancy_service or TenancyService()
        self.passwords = password_service or PasswordService()
        self.totp = totp_service or TOTPService()
        self.tokens = token_service or TokenService()
        self.rate_limiter = rate_limiter or LoginRateLimiter()
        self.email_sender = email_sender or InMemoryEmailVerificationSender()
        self._audit_hook = audit_hook
        self.require_verified_email = require_verified_email

    @property
    def config(self) -> AuthConfig:
        return self.tokens.config

    def _resolve_active_membership(
        self, user_id: UUID, requested_org_id: UUID | None
    ) -> tuple[UUID | None, Role | None]:
        memberships = [
            m
            for m in self.tenancy.repository.list_user_memberships(user_id)
            if m.status == "active"
        ]
        if requested_org_id is not None:
            for m in memberships:
                if m.organization_id == requested_org_id:
                    return m.organization_id, m.role
            raise AuthError(
                "User is not an active member of the requested organization.",
                code="AUTH_ORG_MEMBERSHIP_INVALID",
                status_code=403,
            )
        if memberships:
            return memberships[0].organization_id, memberships[0].role
        return None, None

    def _user_holds_privileged_role(
        self, user_id: UUID, active_role: Role | None
    ) -> bool:
        if self.totp.is_mfa_mandatory_for_role(active_role):
            return True
        return any(
            m.status == "active" and self.totp.is_mfa_mandatory_for_role(m.role)
            for m in self.tenancy.repository.list_user_memberships(user_id)
        )

    def register(self, *, email: str, password: str) -> RegisterResponse:
        email_norm = email.strip().lower()
        if not _EMAIL_RE.match(email_norm):
            raise AuthError(
                "Invalid email address.",
                code="AUTH_INVALID_EMAIL",
                status_code=422,
            )
        if self.repo.get_user_by_email(email_norm) is not None:
            raise AuthError(
                "An account with this email already exists.",
                code="AUTH_EMAIL_EXISTS",
                status_code=409,
            )
        pw_hash = self.passwords.hash_password(password)
        user = UserRecord(
            id=uuid4(),
            email=email_norm,
            password_hash=pw_hash,
            email_verified=False,
        )
        self.repo.create_user(user)
        verify_token = self.tokens.issue_email_verification_token(
            user_id=user.id, email=email_norm
        )
        self.email_sender.send_verification_email(
            user_id=user.id,
            email=email_norm,
            raw_token=verify_token,
        )
        logger.info("auth.user_registered", user_id=str(user.id))
        return RegisterResponse(
            user_id=user.id,
            email_verified=False,
            verification_email_sent=True,
        )

    def verify_email(self, *, token: str) -> VerifyEmailResponse:
        user_id, email_norm = self.tokens.verify_email_verification_token(token)
        user = self.repo.get_user_by_id(user_id)
        if user is None or user.email != email_norm:
            raise AuthError(
                "Email verification target account not found.",
                code="AUTH_INVALID_EMAIL_TOKEN",
                status_code=400,
            )
        if not user.email_verified:
            user.email_verified = True
            user.email_verified_at = datetime.now(UTC)
            self.repo.update_user(user)
            logger.info("auth.email_verified", user_id=str(user.id))
        return VerifyEmailResponse(user_id=user.id, email_verified=True)

    def _issue_refresh_family(
        self,
        *,
        user_id: UUID,
        org_id: UUID | None,
        mfa_verified: bool,
        now: datetime,
    ) -> str:
        raw_refresh, refresh_hash = self.tokens.generate_refresh_token()
        family_id = uuid4()
        family = RefreshFamilyRecord(
            family_id=family_id,
            user_id=user_id,
            org_id=org_id,
            mfa_verified=mfa_verified,
            created_at=now,
        )
        initial = RefreshTokenRecord(
            id=uuid4(),
            family_id=family_id,
            user_id=user_id,
            token_hash=refresh_hash,
            generation=1,
            parent_id=None,
            expires_at=now + timedelta(days=self.config.refresh_token_ttl_days),
            created_at=now,
        )
        self.repo.create_refresh_family(family, initial)
        return raw_refresh

    def login(
        self,
        *,
        email: str,
        password: str,
        totp_code: str | None = None,
        org_id: UUID | None = None,
        client_ip: str = "127.0.0.1",
        now: datetime | None = None,
    ) -> LoginOutcome:
        email_norm = email.strip().lower()
        decision = self.rate_limiter.check(email=email_norm, client_ip=client_ip)
        if not decision.allowed:
            logger.warning("auth.login_rate_limited", retry_after=decision.retry_after_seconds)
            raise AuthError(
                "Too many failed login attempts. Please retry later.",
                code="AUTH_RATE_LIMITED",
                status_code=429,
                headers={"Retry-After": str(decision.retry_after_seconds)},
                details={"retry_after_seconds": decision.retry_after_seconds},
            )

        user = self.repo.get_user_by_email(email_norm)
        if user is None:
            self.passwords.dummy_verify(password)
            self.rate_limiter.record_failure(email=email_norm, client_ip=client_ip)
            raise AuthError(
                "Invalid email or password.",
                code="AUTH_INVALID_CREDENTIALS",
                status_code=401,
            )

        if not self.passwords.verify_password(user.password_hash, password):
            self.rate_limiter.record_failure(email=email_norm, client_ip=client_ip)
            logger.warning("auth.login_bad_password", user_id=str(user.id))
            raise AuthError(
                "Invalid email or password.",
                code="AUTH_INVALID_CREDENTIALS",
                status_code=401,
            )

        if self.require_verified_email and not user.email_verified:
            raise AuthError(
                "Email verification is required before signing in.",
                code="AUTH_EMAIL_NOT_VERIFIED",
                status_code=403,
            )

        if self.passwords.needs_rehash(user.password_hash):
            user.password_hash = self.passwords.hash_password(password)
            self.repo.update_user(user)

        active_org_id, active_role = self._resolve_active_membership(user.id, org_id)
        is_privileged = self._user_holds_privileged_role(user.id, active_role)
        ref_now = now or datetime.now(UTC)

        mfa_verified = False
        mfa_enrollment_required = False
        scope: str = "full"

        if user.mfa_enabled:
            if not totp_code:
                raise AuthError(
                    "TOTP MFA code is required.",
                    code="AUTH_MFA_REQUIRED",
                    status_code=401,
                )
            if not user.mfa_secret:
                raise AuthError(
                    "MFA configuration invalid.",
                    code="AUTH_MFA_INVALID",
                    status_code=401,
                )
            ok, matched_step = self.totp.verify_code(
                secret=user.mfa_secret,
                code=totp_code,
                last_used_step=user.last_used_totp_step,
                now=ref_now,
            )
            if not ok or matched_step is None:
                self.rate_limiter.record_failure(email=email_norm, client_ip=client_ip)
                logger.warning("auth.login_bad_mfa", user_id=str(user.id))
                raise AuthError(
                    "Invalid or replayed TOTP MFA code.",
                    code="AUTH_MFA_INVALID",
                    status_code=401,
                )
            user.last_used_totp_step = matched_step
            self.repo.update_user(user)
            mfa_verified = True
        elif is_privileged:
            # Owner/admin without MFA enrolled receives a restricted enrollment-only token.
            mfa_enrollment_required = True
            scope = "mfa_enroll"

        self.rate_limiter.reset(email=email_norm, client_ip=client_ip)

        access_token, _ = self.tokens.issue_access_token(
            user_id=user.id,
            email=user.email,
            org_id=active_org_id,
            role=active_role,
            mfa_enabled=user.mfa_enabled,
            mfa_verified=mfa_verified,
            scope="mfa_enroll" if scope == "mfa_enroll" else "full",
            now=ref_now,
        )

        raw_refresh: str | None = None
        if not mfa_enrollment_required:
            raw_refresh = self._issue_refresh_family(
                user_id=user.id,
                org_id=active_org_id,
                mfa_verified=mfa_verified,
                now=ref_now,
            )

        logger.info(
            "auth.login_success",
            user_id=str(user.id),
            org_id=str(active_org_id) if active_org_id else None,
            mfa_verified=mfa_verified,
            mfa_enrollment_required=mfa_enrollment_required,
        )
        return LoginOutcome(
            response=TokenResponse(
                access_token=access_token,
                expires_in=self.config.access_token_ttl_minutes * 60,
                user_id=user.id,
                org_id=active_org_id,
                role=active_role.value if active_role else None,
                mfa_verified=mfa_verified,
                mfa_enrollment_required=mfa_enrollment_required,
            ),
            raw_refresh_token=raw_refresh,
        )

    def refresh_session(
        self,
        *,
        raw_refresh_token: str | None,
        now: datetime | None = None,
    ) -> LoginOutcome:
        if not raw_refresh_token:
            raise AuthError(
                "Refresh cookie is missing.",
                code="AUTH_REFRESH_MISSING",
                status_code=401,
            )
        token_hash = self.tokens.hash_refresh_token(raw_refresh_token)
        token = self.repo.get_refresh_token_by_hash(token_hash)
        if token is None:
            raise AuthError(
                "Refresh token is invalid.",
                code="AUTH_REFRESH_INVALID",
                status_code=401,
                clear_refresh_cookie=True,
            )

        family = self.repo.get_refresh_family(token.family_id)
        if family is None:
            raise AuthError(
                "Refresh token family not found.",
                code="AUTH_REFRESH_INVALID",
                status_code=401,
                clear_refresh_cookie=True,
            )

        ref_now = now or datetime.now(UTC)

        # Reuse detection: if token was already rotated/used or family was revoked, revoke entire family.
        if (
            token.used_at is not None
            or token.revoked_at is not None
            or family.revoked_at is not None
        ):
            self.repo.revoke_refresh_family(
                family_id=family.family_id,
                revoked_at=ref_now,
                reason="refresh_token_reuse_detected",
            )
            logger.warning(
                "auth.refresh_reuse_detected",
                user_id=str(family.user_id),
                family_id=str(family.family_id),
            )
            if self._audit_hook is not None:
                self._audit_hook(
                    "auth.refresh_reuse_detected",
                    {
                        "user_id": str(family.user_id),
                        "family_id": str(family.family_id),
                        "org_id": str(family.org_id) if family.org_id else "",
                    },
                )
            raise AuthError(
                "Refresh token reuse detected; session family revoked.",
                code="AUTH_REFRESH_REUSE_DETECTED",
                status_code=401,
                clear_refresh_cookie=True,
            )

        if token.expires_at <= ref_now:
            self.repo.revoke_refresh_family(
                family_id=family.family_id,
                revoked_at=ref_now,
                reason="refresh_token_expired",
            )
            raise AuthError(
                "Refresh token has expired.",
                code="AUTH_REFRESH_EXPIRED",
                status_code=401,
                clear_refresh_cookie=True,
            )

        user = self.repo.get_user_by_id(family.user_id)
        if user is None or user.status != "active":
            self.repo.revoke_refresh_family(
                family_id=family.family_id,
                revoked_at=ref_now,
                reason="user_unavailable",
            )
            raise AuthError(
                "Account is unavailable.",
                code="AUTH_ACCOUNT_DISABLED",
                status_code=401,
                clear_refresh_cookie=True,
            )

        active_org_id, active_role = self._resolve_active_membership(user.id, family.org_id)
        if self._user_holds_privileged_role(user.id, active_role) and not (
            user.mfa_enabled and family.mfa_verified
        ):
            self.repo.revoke_refresh_family(
                family_id=family.family_id,
                revoked_at=ref_now,
                reason="mfa_policy_changed",
            )
            raise AuthError(
                "TOTP MFA verification is required for privileged workspace roles.",
                code="AUTH_MFA_REQUIRED",
                status_code=401,
                clear_refresh_cookie=True,
            )

        raw_next, next_hash = self.tokens.generate_refresh_token()
        token.used_at = ref_now
        next_token = RefreshTokenRecord(
            id=uuid4(),
            family_id=family.family_id,
            user_id=user.id,
            token_hash=next_hash,
            generation=token.generation + 1,
            parent_id=token.id,
            expires_at=ref_now + timedelta(days=self.config.refresh_token_ttl_days),
            created_at=ref_now,
        )
        self.repo.rotate_refresh_token(current_token=token, next_token=next_token)

        access_token, _ = self.tokens.issue_access_token(
            user_id=user.id,
            email=user.email,
            org_id=active_org_id,
            role=active_role,
            mfa_enabled=user.mfa_enabled,
            mfa_verified=family.mfa_verified,
            scope="full",
            now=ref_now,
        )
        logger.info(
            "auth.refresh_rotated",
            user_id=str(user.id),
            family_id=str(family.family_id),
            generation=next_token.generation,
        )
        return LoginOutcome(
            response=TokenResponse(
                access_token=access_token,
                expires_in=self.config.access_token_ttl_minutes * 60,
                user_id=user.id,
                org_id=active_org_id,
                role=active_role.value if active_role else None,
                mfa_verified=family.mfa_verified,
                mfa_enrollment_required=False,
            ),
            raw_refresh_token=raw_next,
        )

    def logout(self, *, raw_refresh_token: str | None, now: datetime | None = None) -> None:
        if not raw_refresh_token:
            return
        token_hash = self.tokens.hash_refresh_token(raw_refresh_token)
        token = self.repo.get_refresh_token_by_hash(token_hash)
        if token is not None:
            self.repo.revoke_refresh_family(
                family_id=token.family_id,
                revoked_at=now or datetime.now(UTC),
                reason="user_logout",
            )
            logger.info("auth.logout_revoked_family", family_id=str(token.family_id))

    def enroll_mfa(self, *, claims: AccessTokenClaims) -> MFAEnrollResponse:
        user = self.repo.get_user_by_id(claims.user_id)
        if user is None:
            raise AuthError("User not found.", code="AUTH_USER_NOT_FOUND", status_code=404)
        secret = self.totp.generate_secret()
        user.mfa_pending_secret = secret
        self.repo.update_user(user)
        uri = self.totp.provisioning_uri(secret=secret, account_email=user.email)
        logger.info("auth.mfa_enroll_started", user_id=str(user.id))
        return MFAEnrollResponse(
            secret=secret,
            provisioning_uri=uri,
            issuer=self.totp.issuer_name,
        )

    def verify_mfa_enrollment(
        self,
        *,
        claims: AccessTokenClaims,
        totp_code: str,
        now: datetime | None = None,
    ) -> tuple[MFAVerifyResponse, str]:
        user = self.repo.get_user_by_id(claims.user_id)
        if user is None:
            raise AuthError("User not found.", code="AUTH_USER_NOT_FOUND", status_code=404)
        candidate_secret = user.mfa_pending_secret or user.mfa_secret
        if not candidate_secret:
            raise AuthError(
                "MFA enrollment has not been initiated.",
                code="AUTH_MFA_NOT_ENROLLED",
                status_code=400,
            )

        ref_now = now or datetime.now(UTC)
        ok, matched_step = self.totp.verify_code(
            secret=candidate_secret,
            code=totp_code,
            last_used_step=user.last_used_totp_step,
            now=ref_now,
        )
        if not ok or matched_step is None:
            raise AuthError(
                "Invalid TOTP MFA verification code.",
                code="AUTH_MFA_INVALID",
                status_code=401,
            )

        user.mfa_secret = candidate_secret
        user.mfa_pending_secret = None
        user.mfa_enabled = True
        user.last_used_totp_step = matched_step
        self.repo.update_user(user)
        self.tenancy.repository.sync_user_mfa_status(user.id, True)

        active_org_id, active_role = self._resolve_active_membership(user.id, claims.org_id)
        access_token, _ = self.tokens.issue_access_token(
            user_id=user.id,
            email=user.email,
            org_id=active_org_id,
            role=active_role,
            mfa_enabled=True,
            mfa_verified=True,
            scope="full",
            now=ref_now,
        )
        raw_refresh = self._issue_refresh_family(
            user_id=user.id,
            org_id=active_org_id,
            mfa_verified=True,
            now=ref_now,
        )
        logger.info("auth.mfa_activated", user_id=str(user.id))
        return (
            MFAVerifyResponse(
                mfa_enabled=True,
                access_token=access_token,
                expires_in=self.config.access_token_ttl_minutes * 60,
                mfa_verified=True,
            ),
            raw_refresh,
        )
