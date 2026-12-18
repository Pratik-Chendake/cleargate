"""Database package exports for privacy-core."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.db.config import DatabaseSettings, get_database_settings, normalize_async_database_url
from app.db.models import (
    ApiKey,
    ApprovalRequest,
    AuditEvent,
    Base,
    BillingEvent,
    DetectedEntity,
    Document,
    DocumentProcessingJob,
    DocumentVersion,
    GatewayRequest,
    Organization,
    OrganizationMember,
    OrganizationSubscription,
    Permission,
    PolicyRule,
    PrivacyPolicy,
    ProviderConnection,
    PseudonymMapping,
    Role,
    RolePermission,
    SanitizationOperation,
    SubscriptionPlan,
    TenantKmsKey,
    TenantMixin,
    UsageMeter,
    User,
)
from app.db.rls import (
    APP_CURRENT_ORG_ID_FN_SQL,
    APPEND_ONLY_TABLES,
    FORBIDDEN_PSEUDONYM_ENTITY_TYPES,
    PARTITIONED_TABLES,
    TENANT_SCOPED_TABLES,
    enable_force_rls_sql,
    monthly_partition_sql,
)
from app.db.roles import ROLE_MIGRATOR, ROLE_RUNTIME

if TYPE_CHECKING:
    from app.db.session import (
        build_async_engine,
        configure_windows_event_loop,
        dispose_engine,
        get_db_session,
        get_engine,
        get_session_factory,
        set_tenant_guc,
        validate_org_id,
        with_system_tx,
        with_tenant_tx,
    )

_SESSION_EXPORTS = frozenset(
    {
        "build_async_engine",
        "configure_windows_event_loop",
        "dispose_engine",
        "get_db_session",
        "get_engine",
        "get_session_factory",
        "set_tenant_guc",
        "validate_org_id",
        "with_system_tx",
        "with_tenant_tx",
    }
)


def __getattr__(name: str) -> Any:
    """Lazily import async session helpers so non-async tools avoid greenlet import overhead."""
    if name in _SESSION_EXPORTS:
        from app.db import session

        return getattr(session, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "APPEND_ONLY_TABLES",
    "APP_CURRENT_ORG_ID_FN_SQL",
    "FORBIDDEN_PSEUDONYM_ENTITY_TYPES",
    "PARTITIONED_TABLES",
    "ROLE_MIGRATOR",
    "ROLE_RUNTIME",
    "TENANT_SCOPED_TABLES",
    "ApiKey",
    "ApprovalRequest",
    "AuditEvent",
    "Base",
    "BillingEvent",
    "DatabaseSettings",
    "DetectedEntity",
    "Document",
    "DocumentProcessingJob",
    "DocumentVersion",
    "GatewayRequest",
    "Organization",
    "OrganizationMember",
    "OrganizationSubscription",
    "Permission",
    "PolicyRule",
    "PrivacyPolicy",
    "ProviderConnection",
    "PseudonymMapping",
    "Role",
    "RolePermission",
    "SanitizationOperation",
    "SubscriptionPlan",
    "TenantKmsKey",
    "TenantMixin",
    "UsageMeter",
    "User",
    "build_async_engine",
    "configure_windows_event_loop",
    "dispose_engine",
    "enable_force_rls_sql",
    "get_database_settings",
    "get_db_session",
    "get_engine",
    "get_session_factory",
    "monthly_partition_sql",
    "normalize_async_database_url",
    "set_tenant_guc",
    "validate_org_id",
    "with_system_tx",
    "with_tenant_tx",
]
