"""FastAPI application entrypoint for privacy-core control plane."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.audit.router import router as audit_router
from app.auth.exceptions import install_security_exception_handlers
from app.auth.router import create_auth_router
from app.billing.router import router as billing_router
from app.core.config import Settings, get_settings
from app.core.dependencies import AppContainer, build_container
from app.core.dev_bridge import create_dev_bridge_router
from app.core.errors import DependencyUnavailableError, register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import RequestContextMiddleware
from app.documents.router import router as documents_router
from app.policies.router import router as policies_router
from app.tenancy.router import create_tenancy_router

logger = get_logger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    container_override: AppContainer | None = None,
    db_health_check: Callable[[], bool] | None = None,
) -> FastAPI:
    """Construct configured FastAPI control-plane application."""
    cfg = settings or get_settings()
    if cfg.enable_dev_spike_bridge and cfg.environment not in {"local", "dev"}:
        raise RuntimeError("Dev spike bridge cannot be enabled outside local/dev environments")
    if cfg.allow_dev_header_auth and cfg.environment not in {"local", "dev"}:
        raise RuntimeError("Dev header auth cannot be enabled outside local/dev environments")
    if cfg.environment in {"staging", "production"}:
        if cfg.jwt_secret_key.startswith("dev-only-"):
            raise RuntimeError("Non-dev JWT signing key must be configured in staging/production")
        if cfg.hmac_secret_key.startswith("dev-only-"):
            raise RuntimeError("Non-dev HMAC secret key must be configured in staging/production")
        if cfg.dev_storage_signing_secret.startswith("dev-only-"):
            raise RuntimeError("Non-dev storage signing secret must be configured in staging/production")

    configure_logging()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger.info("privacy_core_starting", environment=cfg.environment, region=cfg.region)
        yield
        logger.info("privacy_core_stopping")

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        lifespan=lifespan,
        docs_url="/api/docs" if cfg.environment in {"local", "dev"} else None,
        redoc_url=None,
    )

    container = container_override or build_container(cfg)
    application.state.container = container
    application.state.db_health_check = db_health_check or (lambda: True)

    application.add_middleware(RequestContextMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Org-ID", "X-Request-ID"],
    )

    register_exception_handlers(application)
    install_security_exception_handlers(application)

    def _healthz() -> dict[str, str]:
        return {"status": "ok", "service": "privacy-core", "region": cfg.region}

    def _readyz(request: Request) -> JSONResponse:
        ctr: AppContainer = request.app.state.container
        db_check: Callable[[], bool] = request.app.state.db_health_check
        checks: dict[str, bool] = {}
        try:
            checks["postgres"] = bool(db_check())
        except Exception as exc:  # noqa: BLE001
            logger.warning("readyz_postgres_failed", exc_type=type(exc).__name__)
            checks["postgres"] = False
        try:
            checks["storage"] = bool(ctr.storage.ping())
        except Exception as exc:  # noqa: BLE001
            logger.warning("readyz_storage_failed", exc_type=type(exc).__name__)
            checks["storage"] = False
        try:
            checks["kms"] = bool(ctr.kms_provider.health_check())
        except Exception as exc:  # noqa: BLE001
            logger.warning("readyz_kms_failed", exc_type=type(exc).__name__)
            checks["kms"] = False

        if not all(checks.values()):
            raise DependencyUnavailableError(
                "One or more control-plane dependencies are unavailable",
                code="DEPENDENCY_UNAVAILABLE",
                details={"checks": checks},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ready", "checks": checks},
        )

    # Probe routes at both root and /api/v1
    application.add_api_route("/healthz", _healthz, methods=["GET"], tags=["health"])
    application.add_api_route("/readyz", _readyz, methods=["GET"], tags=["health"])
    application.add_api_route(
        f"{cfg.api_prefix}/healthz", _healthz, methods=["GET"], tags=["health"]
    )
    application.add_api_route(
        f"{cfg.api_prefix}/readyz", _readyz, methods=["GET"], tags=["health"]
    )

    # /api/v1 domain routers
    api_prefix = cfg.api_prefix
    application.include_router(
        create_auth_router(container.auth_service),
        prefix=api_prefix,
    )
    application.include_router(
        create_tenancy_router(container.tenancy_service, container.principal_resolver),
        prefix=api_prefix,
    )
    application.include_router(documents_router, prefix=api_prefix)
    application.include_router(policies_router, prefix=api_prefix)
    application.include_router(audit_router, prefix=api_prefix)
    application.include_router(billing_router, prefix=api_prefix)

    if cfg.enable_dev_spike_bridge and cfg.environment in {"local", "dev"}:
        application.include_router(create_dev_bridge_router(), prefix=api_prefix)

    return application


app = create_app()
