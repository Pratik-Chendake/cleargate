"""Shared FastAPI dependency container, tenant context extraction, and RBAC guards."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Header, Request

from app.audit.service import AuditService, InMemoryAuditRepository
from app.auth.router import build_principal_resolver
from app.auth.service import AuthService
from app.auth.tokens import AuthConfig, TokenService
from app.billing.service import InMemoryQuotaRepository, QuotaService
from app.core.config import Settings
from app.core.errors import ValidationAppError
from app.core.logging import bind_request_context
from app.documents.jobs import (
    InMemoryJobDispatcher,
    JobDispatcher,
    ProcrastinateJobDispatcher,
)
from app.documents.service import DocumentService, InMemoryDocumentRepository
from app.policies.engine import PolicyEngine
from app.policies.service import InMemoryPolicyRepository, PolicyService
from app.storage.service import (
    InMemoryStorageBackend,
    ObjectStorageBackend,
    S3StorageBackend,
    StorageService,
)
from app.tenancy.context import TenantContext
from app.tenancy.rbac import Permission, Role, get_permissions_for_role
from app.tenancy.router import PrincipalResolver
from app.tenancy.service import TenancyService
from app.vault.providers import (
    AwsKmsMumbaiProvider,
    KMSProvider,
    LocalDeterministicTestKMSProvider,
)
from app.vault.service import VaultService


@dataclass(slots=True)
class AppContainer:
    """Dependency container wired on app.state.container."""

    settings: Settings
    storage: StorageService
    audit: AuditService
    quota: QuotaService
    policy_engine: PolicyEngine
    policies: PolicyService
    dispatcher: JobDispatcher
    documents: DocumentService
    tenancy_service: TenancyService
    auth_service: AuthService
    kms_provider: KMSProvider
    vault_service: VaultService
    principal_resolver: PrincipalResolver


def build_container(settings: Settings) -> AppContainer:
    """Instantiate control-plane services from settings."""
    storage_backend: ObjectStorageBackend
    if settings.storage_backend == "s3":
        storage_backend = S3StorageBackend(settings)
    else:
        storage_backend = InMemoryStorageBackend(
            signing_secret=settings.dev_storage_signing_secret,
            base_url=f"{settings.api_prefix}/dev-bridge/storage",
        )
    storage = StorageService(storage_backend, settings)

    audit = AuditService(InMemoryAuditRepository(), storage)
    quota = QuotaService(InMemoryQuotaRepository())
    policy_engine = PolicyEngine()
    policies = PolicyService(InMemoryPolicyRepository())

    if settings.job_dispatcher_backend == "procrastinate":
        dispatcher: JobDispatcher = ProcrastinateJobDispatcher(settings)
    else:
        dispatcher = InMemoryJobDispatcher()

    documents = DocumentService(
        repo=InMemoryDocumentRepository(),
        storage=storage,
        quota=quota,
        policies=policies,
        policy_engine=policy_engine,
        audit=audit,
        dispatcher=dispatcher,
        settings=settings,
    )

    tenancy_service = TenancyService()
    token_service = TokenService(
        AuthConfig(
            jwt_secret=settings.jwt_secret_key,
            jwt_algorithm=settings.jwt_algorithm,
            cookie_secure=(settings.environment not in {"local", "dev"}),
        )
    )
    auth_service = AuthService(
        tenancy_service=tenancy_service,
        token_service=token_service,
        require_verified_email=(settings.environment not in {"local", "dev"}),
    )
    principal_resolver = build_principal_resolver(auth_service)

    if settings.kms_provider == "aws_mumbai":
        kms_provider: KMSProvider = AwsKmsMumbaiProvider()
    else:
        kms_provider = LocalDeterministicTestKMSProvider()
    vault_service = VaultService(kms_provider=kms_provider)

    return AppContainer(
        settings=settings,
        storage=storage,
        audit=audit,
        quota=quota,
        policy_engine=policy_engine,
        policies=policies,
        dispatcher=dispatcher,
        documents=documents,
        tenancy_service=tenancy_service,
        auth_service=auth_service,
        kms_provider=kms_provider,
        vault_service=vault_service,
        principal_resolver=principal_resolver,
    )


def get_container(request: Request) -> AppContainer:
    """Fetch AppContainer from FastAPI app state."""
    return request.app.state.container


def get_request_id(request: Request) -> str:
    """Return active request_id assigned by RequestContextMiddleware."""
    return str(getattr(request.state, "request_id", "unknown"))


def get_idempotency_key(
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> str:
    """Validate required UUID Idempotency-Key header on mutating dispatches."""
    if not idempotency_key:
        raise ValidationAppError(
            "Idempotency-Key header is required",
            code="MISSING_IDEMPOTENCY_KEY",
        )
    try:
        parsed = UUID(idempotency_key.strip())
    except ValueError as exc:
        raise ValidationAppError(
            "Idempotency-Key must be a valid UUID",
            code="INVALID_IDEMPOTENCY_KEY",
        ) from exc
    return str(parsed)


def get_tenant_context(
    request: Request,
    container: Annotated[AppContainer, Depends(get_container)],
) -> TenantContext:
    """Resolve authenticated TenantContext; optional dev header auth strictly limited to local/dev."""
    auth_header = request.headers.get("Authorization", "")
    settings = container.settings
    if (
        not auth_header
        and settings.allow_dev_header_auth
        and settings.environment in {"local", "dev"}
        and request.headers.get("X-Dev-Org-ID")
    ):
        org_uuid = UUID(request.headers["X-Dev-Org-ID"].strip())
        user_uuid = UUID(
            request.headers.get("X-Dev-User-ID", str(uuid.uuid5(org_uuid, "dev-owner"))).strip()
        )
        role_raw = request.headers.get("X-Dev-Role", "owner").strip().lower()
        role = Role(role_raw)
        req_id = get_request_id(request)
        bind_request_context(org_id=str(org_uuid), actor_id=str(user_uuid))
        return TenantContext(
            org_id=org_uuid,
            user_id=user_uuid,
            role=role,
            permissions=get_permissions_for_role(role),
            mfa_verified=True,
            request_id=req_id,
        )

    principal = container.principal_resolver(request)
    ctx = container.tenancy_service.resolve_user_context(
        user_id=principal.user_id,
        org_id=principal.org_id,
        mfa_verified=principal.mfa_verified,
        request_id=principal.request_id or get_request_id(request),
    )
    bind_request_context(org_id=str(ctx.org_id), actor_id=str(ctx.user_id))
    return ctx


def require_permission(permission: Permission) -> Callable[[TenantContext], TenantContext]:
    """Build a FastAPI dependency enforcing a specific RBAC permission (and owner/admin MFA)."""

    def _checker(ctx: Annotated[TenantContext, Depends(get_tenant_context)]) -> TenantContext:
        ctx.require_permission(permission)
        return ctx

    return _checker
