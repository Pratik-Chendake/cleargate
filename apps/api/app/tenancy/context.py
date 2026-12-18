"""Tenant context, RFC 9457 tenancy errors, and fail-closed PostgreSQL RLS GUC binding."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.tenancy.rbac import PRIVILEGED_MFA_ROLES, Permission, Role, has_permission

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


class TenancyError(Exception):
    """Base error for multi-tenant isolation, RBAC, and organization operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status_code: int = 403,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details: dict[str, Any] = details or {}

    def to_envelope(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "request_id": request_id,
                "details": self.details,
            }
        }


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Authenticated, tenant-scoped execution context."""

    org_id: UUID
    user_id: UUID
    role: Role
    permissions: frozenset[str]
    mfa_verified: bool
    request_id: str = ""

    def require_permission(self, permission: Permission | str) -> None:
        """Fail closed if the actor lacks the required permission or mandatory MFA."""
        perm_str = permission.value if isinstance(permission, Permission) else permission
        if self.role in PRIVILEGED_MFA_ROLES and not self.mfa_verified:
            raise TenancyError(
                "TOTP MFA enrollment and verification are mandatory for owner/admin roles.",
                code="AUTH_MFA_ENROLLMENT_REQUIRED",
                status_code=403,
                details={"role": self.role.value},
            )
        if perm_str not in self.permissions or not has_permission(self.role, perm_str):
            raise TenancyError(
                f"Role '{self.role.value}' is not authorized for '{perm_str}'.",
                code="RBAC_FORBIDDEN",
                status_code=403,
                details={"required_permission": perm_str, "role": self.role.value},
            )


def _validate_org_uuid(org_id: UUID | str | None) -> str:
    if org_id is None:
        raise TenancyError(
            "Tenant organization_id is required before opening a tenant-scoped transaction.",
            code="TENANCY_CONTEXT_MISSING",
            status_code=401,
        )
    try:
        parsed = org_id if isinstance(org_id, UUID) else UUID(str(org_id))
    except (ValueError, TypeError) as exc:
        raise TenancyError(
            "Invalid organization_id UUID for tenant RLS context.",
            code="TENANCY_CONTEXT_INVALID",
            status_code=400,
        ) from exc
    return str(parsed)


def bind_tenant_guc_sync(session: Session, org_id: UUID | str | None) -> str:
    """Bind transaction-local PostgreSQL ``app.current_org_id`` GUC synchronously."""
    org_str = _validate_org_uuid(org_id)
    session.execute(
        text("SELECT set_config('app.current_org_id', :org_id, true)"),
        {"org_id": org_str},
    )
    return org_str


async def bind_tenant_guc_async(session: AsyncSession, org_id: UUID | str | None) -> str:
    """Bind transaction-local PostgreSQL ``app.current_org_id`` GUC asynchronously."""
    org_str = _validate_org_uuid(org_id)
    await session.execute(
        text("SELECT set_config('app.current_org_id', :org_id, true)"),
        {"org_id": org_str},
    )
    return org_str
