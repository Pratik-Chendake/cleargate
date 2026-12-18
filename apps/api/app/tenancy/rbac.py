"""RBAC role definitions and permission matrix with strict vault:restore separation."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    """Supported workspace roles."""

    OWNER = "owner"
    ADMIN = "admin"
    REVIEWER = "reviewer"
    MEMBER = "member"
    AUDITOR = "auditor"


class Permission(StrEnum):
    """Granular workspace permissions."""

    ORG_READ = "org:read"
    ORG_UPDATE = "org:update"
    ORG_DELETE = "org:delete"

    MEMBERS_READ = "members:read"
    MEMBERS_INVITE = "members:invite"
    MEMBERS_UPDATE_ROLE = "members:update_role"
    MEMBERS_REMOVE = "members:remove"

    DOCUMENTS_CREATE = "documents:create"
    DOCUMENTS_READ = "documents:read"
    DOCUMENTS_DELETE = "documents:delete"
    DOCUMENTS_SANITIZE = "documents:sanitize"

    ENTITIES_READ = "entities:read"
    ENTITIES_OVERRIDE = "entities:override"
    MANUAL_BOXES_WRITE = "manual_boxes:write"

    POLICIES_READ = "policies:read"
    POLICIES_WRITE = "policies:write"

    APPROVALS_DECIDE = "approvals:decide"

    AUDIT_READ = "audit:read"
    AUDIT_EXPORT = "audit:export"

    BILLING_READ = "billing:read"
    BILLING_MANAGE = "billing:manage"

    # Separated vault permissions: pseudonymize (encrypt) vs restore (decrypt PII).
    VAULT_PSEUDONYMIZE = "vault:pseudonymize"
    VAULT_RESTORE = "vault:restore"


PRIVILEGED_MFA_ROLES: frozenset[Role] = frozenset({Role.OWNER, Role.ADMIN})

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.OWNER: frozenset(Permission),
    Role.ADMIN: frozenset(
        {
            Permission.ORG_READ,
            Permission.ORG_UPDATE,
            Permission.MEMBERS_READ,
            Permission.MEMBERS_INVITE,
            Permission.MEMBERS_UPDATE_ROLE,
            Permission.MEMBERS_REMOVE,
            Permission.DOCUMENTS_CREATE,
            Permission.DOCUMENTS_READ,
            Permission.DOCUMENTS_DELETE,
            Permission.DOCUMENTS_SANITIZE,
            Permission.ENTITIES_READ,
            Permission.ENTITIES_OVERRIDE,
            Permission.MANUAL_BOXES_WRITE,
            Permission.POLICIES_READ,
            Permission.POLICIES_WRITE,
            Permission.APPROVALS_DECIDE,
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
            Permission.BILLING_READ,
            Permission.VAULT_PSEUDONYMIZE,
            # Note: VAULT_RESTORE (plaintext pseudonym unsealing) is strictly OWNER-only
            # to match PostgreSQL seed policy in 001_init_schema.py.
        }
    ),
    Role.REVIEWER: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.DOCUMENTS_CREATE,
            Permission.DOCUMENTS_READ,
            Permission.DOCUMENTS_SANITIZE,
            Permission.ENTITIES_READ,
            Permission.ENTITIES_OVERRIDE,
            Permission.MANUAL_BOXES_WRITE,
            Permission.POLICIES_READ,
            Permission.APPROVALS_DECIDE,
            Permission.AUDIT_READ,
            Permission.VAULT_PSEUDONYMIZE,
        }
    ),
    Role.MEMBER: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.DOCUMENTS_CREATE,
            Permission.DOCUMENTS_READ,
            Permission.DOCUMENTS_SANITIZE,
            Permission.ENTITIES_READ,
            Permission.POLICIES_READ,
            Permission.VAULT_PSEUDONYMIZE,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.ORG_READ,
            Permission.MEMBERS_READ,
            Permission.DOCUMENTS_READ,
            Permission.ENTITIES_READ,
            Permission.POLICIES_READ,
            Permission.AUDIT_READ,
            Permission.AUDIT_EXPORT,
            Permission.BILLING_READ,
        }
    ),
}


def normalize_role(role: Role | str) -> Role:
    """Coerce a role string or enum into a canonical Role."""
    if isinstance(role, Role):
        return role
    return Role(role.strip().lower())


def get_permissions_for_role(role: Role | str) -> frozenset[str]:
    """Return all string permission codes granted to the role."""
    resolved = normalize_role(role)
    return frozenset(perm.value for perm in ROLE_PERMISSIONS[resolved])


def has_permission(role: Role | str, permission: Permission | str) -> bool:
    """Return True if ``role`` holds ``permission``."""
    resolved_role = normalize_role(role)
    perm_value = permission.value if isinstance(permission, Permission) else permission
    return perm_value in get_permissions_for_role(resolved_role)


def can_assign_role(actor_role: Role | str, target_role: Role | str) -> bool:
    """Enforce privilege hierarchy when inviting or changing member roles."""
    actor = normalize_role(actor_role)
    target = normalize_role(target_role)
    if actor == Role.OWNER:
        return target in {Role.OWNER, Role.ADMIN, Role.REVIEWER, Role.MEMBER, Role.AUDITOR}
    if actor == Role.ADMIN:
        return target in {Role.ADMIN, Role.REVIEWER, Role.MEMBER, Role.AUDITOR}
    return False
