"""Authentication exceptions and RFC 9457 FastAPI exception handler installer."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.tenancy.context import TenancyError
from app.vault.exceptions import VaultError


class AuthError(Exception):
    """Authentication/session error carrying RFC 9457 envelope metadata."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status_code: int = 401,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        clear_refresh_cookie: bool = False,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details: dict[str, Any] = details or {}
        self.headers = headers or {}
        self.clear_refresh_cookie = clear_refresh_cookie

    def to_envelope(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "request_id": request_id,
                "details": self.details,
            }
        }


def _resolve_request_id(request: Request) -> str:
    req_id = getattr(request.state, "request_id", None) or request.headers.get("X-Request-ID")
    return str(req_id) if req_id else str(uuid4())


def install_security_exception_handlers(
    app: FastAPI,
    *,
    refresh_cookie_name: str = "pw_refresh_token",
    refresh_cookie_path: str = "/api/v1/auth",
) -> None:
    """Register RFC 9457 ErrorEnvelope handlers for AuthError, TenancyError, and VaultError."""

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        resp = JSONResponse(
            status_code=exc.status_code,
            content=exc.to_envelope(_resolve_request_id(request)),
            headers=exc.headers or None,
        )
        if exc.clear_refresh_cookie:
            resp.delete_cookie(key=refresh_cookie_name, path=refresh_cookie_path)
        return resp

    @app.exception_handler(TenancyError)
    async def _handle_tenancy_error(request: Request, exc: TenancyError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_envelope(_resolve_request_id(request)),
        )

    @app.exception_handler(VaultError)
    async def _handle_vault_error(request: Request, exc: VaultError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_envelope(_resolve_request_id(request)),
        )
