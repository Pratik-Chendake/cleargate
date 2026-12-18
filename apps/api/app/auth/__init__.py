"""Authentication, MFA, JWT/refresh rotation, and rate-limiting package."""

from app.auth.exceptions import AuthError, install_security_exception_handlers
from app.auth.mfa import (
    DEFAULT_TOTP_INTERVAL_SECONDS,
    DEFAULT_TOTP_ISSUER,
    DEFAULT_TOTP_VALID_WINDOW,
    TOTPService,
)
from app.auth.passwords import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, PasswordService
from app.auth.rate_limit import (
    DEFAULT_MAX_LOGIN_ATTEMPTS,
    DEFAULT_WINDOW_SECONDS,
    LoginRateLimiter,
    RateLimitDecision,
)
from app.auth.router import build_principal_resolver, create_auth_router
from app.auth.schemas import (
    LoginRequest,
    MFAEnrollResponse,
    MFAVerifyRequest,
    MFAVerifyResponse,
    RegisterRequest,
    RegisterResponse,
    TokenResponse,
    VerifyEmailRequest,
    VerifyEmailResponse,
)
from app.auth.service import (
    AuthRepository,
    AuthService,
    EmailVerificationSender,
    InMemoryAuthRepository,
    InMemoryEmailVerificationSender,
    LoginOutcome,
    RefreshFamilyRecord,
    RefreshTokenRecord,
    UserRecord,
)
from app.auth.tokens import (
    ACCESS_TOKEN_TTL_MINUTES,
    EMAIL_VERIFY_TTL_HOURS,
    REFRESH_TOKEN_TTL_DAYS,
    AccessTokenClaims,
    AuthConfig,
    TokenService,
)

__all__ = [
    "ACCESS_TOKEN_TTL_MINUTES",
    "DEFAULT_MAX_LOGIN_ATTEMPTS",
    "DEFAULT_TOTP_INTERVAL_SECONDS",
    "DEFAULT_TOTP_ISSUER",
    "DEFAULT_TOTP_VALID_WINDOW",
    "DEFAULT_WINDOW_SECONDS",
    "EMAIL_VERIFY_TTL_HOURS",
    "MAX_PASSWORD_LENGTH",
    "MIN_PASSWORD_LENGTH",
    "REFRESH_TOKEN_TTL_DAYS",
    "AccessTokenClaims",
    "AuthConfig",
    "AuthError",
    "AuthRepository",
    "AuthService",
    "EmailVerificationSender",
    "InMemoryAuthRepository",
    "InMemoryEmailVerificationSender",
    "LoginOutcome",
    "LoginRateLimiter",
    "LoginRequest",
    "MFAEnrollResponse",
    "MFAVerifyRequest",
    "MFAVerifyResponse",
    "PasswordService",
    "RateLimitDecision",
    "RefreshFamilyRecord",
    "RefreshTokenRecord",
    "RegisterRequest",
    "RegisterResponse",
    "TOTPService",
    "TokenResponse",
    "TokenService",
    "UserRecord",
    "VerifyEmailRequest",
    "VerifyEmailResponse",
    "build_principal_resolver",
    "create_auth_router",
    "install_security_exception_handlers",
]
