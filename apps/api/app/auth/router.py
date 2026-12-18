"""FastAPI router and bearer authentication dependencies for /auth endpoints."""

from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response, status

from app.auth.exceptions import AuthError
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
from app.auth.service import AuthService
from app.auth.tokens import AccessTokenClaims
from app.tenancy.router import AuthenticatedPrincipal


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthError(
            "Missing or malformed Bearer authorization header.",
            code="AUTH_BEARER_MISSING",
            status_code=401,
        )
    return token.strip()


def _extract_client_ip(request: Request) -> str:
    app_state = getattr(getattr(request, "app", None), "state", None)
    container = getattr(app_state, "container", None)
    settings = getattr(container, "settings", None)
    if getattr(settings, "trust_proxy_headers", False):
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _set_refresh_cookie(response: Response, auth_service: AuthService, raw_token: str) -> None:
    cfg = auth_service.config
    response.set_cookie(
        key=cfg.refresh_cookie_name,
        value=raw_token,
        max_age=cfg.refresh_token_ttl_days * 24 * 60 * 60,
        path=cfg.refresh_cookie_path,
        domain=cfg.cookie_domain,
        secure=cfg.cookie_secure,
        httponly=True,
        samesite=cfg.cookie_samesite,
    )


def _clear_refresh_cookie(response: Response, auth_service: AuthService) -> None:
    cfg = auth_service.config
    response.delete_cookie(
        key=cfg.refresh_cookie_name,
        path=cfg.refresh_cookie_path,
        domain=cfg.cookie_domain,
    )


def build_principal_resolver(auth_service: AuthService):
    """Create a FastAPI principal resolver compatible with tenancy.router."""

    def resolve_principal(request: Request) -> AuthenticatedPrincipal:
        token = _extract_bearer_token(request)
        claims = auth_service.tokens.decode_access_token(token)
        if claims.scope == "mfa_enroll":
            raise AuthError(
                "TOTP MFA enrollment must be completed before accessing workspace resources.",
                code="AUTH_MFA_ENROLLMENT_REQUIRED",
                status_code=403,
            )
        header_org = request.headers.get("X-Org-ID")
        org_id = claims.org_id
        if header_org:
            from uuid import UUID

            try:
                org_id = UUID(header_org.strip())
            except ValueError as exc:
                raise AuthError(
                    "Invalid X-Org-ID header UUID.",
                    code="AUTH_INVALID_ORG_HEADER",
                    status_code=400,
                ) from exc

        req_id = getattr(request.state, "request_id", None) or request.headers.get("X-Request-ID")
        return AuthenticatedPrincipal(
            user_id=claims.user_id,
            email=claims.email,
            org_id=org_id,
            role=claims.role,
            mfa_enabled=claims.mfa_enabled,
            mfa_verified=claims.mfa_verified,
            request_id=str(req_id) if req_id else str(uuid4()),
        )

    return resolve_principal


def create_auth_router(auth_service: AuthService) -> APIRouter:
    """Build the /auth FastAPI APIRouter matching contracts/openapi.yaml."""
    router = APIRouter(prefix="/auth", tags=["auth"])

    def _get_claims(request: Request) -> AccessTokenClaims:
        token = _extract_bearer_token(request)
        return auth_service.tokens.decode_access_token(token)

    @router.post(
        "/register",
        response_model=RegisterResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Register account",
    )
    def register(payload: RegisterRequest) -> RegisterResponse:
        return auth_service.register(email=payload.email, password=payload.password)

    @router.post(
        "/verify-email",
        response_model=VerifyEmailResponse,
        status_code=status.HTTP_200_OK,
        summary="Verify signed email token",
    )
    def verify_email(payload: VerifyEmailRequest) -> VerifyEmailResponse:
        return auth_service.verify_email(token=payload.token)

    @router.post(
        "/login",
        response_model=TokenResponse,
        status_code=status.HTTP_200_OK,
        summary="Authenticate email + password + optional TOTP MFA",
    )
    def login(
        payload: LoginRequest,
        request: Request,
        response: Response,
    ) -> TokenResponse:
        outcome = auth_service.login(
            email=payload.email,
            password=payload.password,
            totp_code=payload.totp_code,
            org_id=payload.org_id,
            client_ip=_extract_client_ip(request),
        )
        if outcome.raw_refresh_token is not None:
            _set_refresh_cookie(response, auth_service, outcome.raw_refresh_token)
        else:
            _clear_refresh_cookie(response, auth_service)
        return outcome.response

    @router.post(
        "/refresh",
        response_model=TokenResponse,
        status_code=status.HTTP_200_OK,
        summary="Rotate refresh token family",
    )
    def refresh(request: Request, response: Response) -> TokenResponse:
        raw_cookie = request.cookies.get(auth_service.config.refresh_cookie_name)
        outcome = auth_service.refresh_session(raw_refresh_token=raw_cookie)
        if outcome.raw_refresh_token is not None:
            _set_refresh_cookie(response, auth_service, outcome.raw_refresh_token)
        return outcome.response

    @router.post(
        "/logout",
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Revoke active session",
    )
    def logout(request: Request, response: Response) -> Response:
        raw_cookie = request.cookies.get(auth_service.config.refresh_cookie_name)
        auth_service.logout(raw_refresh_token=raw_cookie)
        _clear_refresh_cookie(response, auth_service)
        response.status_code = status.HTTP_204_NO_CONTENT
        return response

    @router.post(
        "/mfa/enroll",
        response_model=MFAEnrollResponse,
        status_code=status.HTTP_200_OK,
        summary="Generate TOTP provisioning URI",
    )
    def mfa_enroll(
        claims: Annotated[AccessTokenClaims, Depends(_get_claims)],
    ) -> MFAEnrollResponse:
        return auth_service.enroll_mfa(claims=claims)

    @router.post(
        "/mfa/verify",
        response_model=MFAVerifyResponse,
        status_code=status.HTTP_200_OK,
        summary="Activate TOTP MFA",
    )
    def mfa_verify(
        payload: MFAVerifyRequest,
        response: Response,
        claims: Annotated[AccessTokenClaims, Depends(_get_claims)],
    ) -> MFAVerifyResponse:
        result, raw_refresh = auth_service.verify_mfa_enrollment(
            claims=claims,
            totp_code=payload.totp_code,
        )
        _set_refresh_cookie(response, auth_service, raw_refresh)
        return result

    return router
