"""Negative security tests for RBAC role matrix, vault:restore isolation, MFA gate, and escalation blocks."""

from __future__ import annotations

import uuid

import pytest

from tests.security.conftest import API_ROOT, ensure_sys_path

ensure_sys_path(API_ROOT)

from app.tenancy.context import TenancyError, TenantContext
from app.tenancy.rbac import (
    Permission,
    Role,
    can_assign_role,
    get_permissions_for_role,
    has_permission,
)
from app.tenancy.schemas import InvitationCreate, OrganizationCreate, OrganizationUpdate
from app.tenancy.service import TenancyService


def test_rbac_matrix_isolates_vault_restore_and_admin_mutations() -> None:
    """Verify reviewer/member/auditor lack vault:restore, policies:write, org:update, and members:invite."""
    # Non-privileged roles must NEVER hold vault:restore, policies:write, org:update, or members:invite
    for role in (Role.REVIEWER, Role.MEMBER, Role.AUDITOR):
        assert not has_permission(role, Permission.VAULT_RESTORE)
        assert not has_permission(role, Permission.POLICIES_WRITE)
        assert not has_permission(role, Permission.ORG_UPDATE)
        assert not has_permission(role, Permission.MEMBERS_INVITE)
        assert not has_permission(role, Permission.BILLING_MANAGE)

    # Auditor is strictly read/audit-export only (no mutations or pseudonymization)
    for forbidden_auditor_perm in (
        Permission.DOCUMENTS_CREATE,
        Permission.DOCUMENTS_DELETE,
        Permission.DOCUMENTS_SANITIZE,
        Permission.ENTITIES_OVERRIDE,
        Permission.MANUAL_BOXES_WRITE,
        Permission.APPROVALS_DECIDE,
        Permission.VAULT_PSEUDONYMIZE,
        Permission.VAULT_RESTORE,
    ):
        assert not has_permission(Role.AUDITOR, forbidden_auditor_perm)

    # Member cannot read audit logs, export compliance bundles, approve, or override entities
    for forbidden_member_perm in (
        Permission.AUDIT_READ,
        Permission.AUDIT_EXPORT,
        Permission.APPROVALS_DECIDE,
        Permission.ENTITIES_OVERRIDE,
        Permission.DOCUMENTS_DELETE,
    ):
        assert not has_permission(Role.MEMBER, forbidden_member_perm)

    assert has_permission(Role.OWNER, Permission.VAULT_RESTORE)
    # Least privilege: admin MUST NOT hold vault:restore (matches 001_init_schema.py DB seed)
    assert not has_permission(Role.ADMIN, Permission.VAULT_RESTORE)


def test_owner_and_admin_without_mfa_fail_closed() -> None:
    """Owner/admin TenantContext with mfa_verified=False must be blocked on any permission check."""
    org_id = uuid.uuid4()
    user_id = uuid.uuid4()

    for role in (Role.OWNER, Role.ADMIN):
        ctx = TenantContext(
            org_id=org_id,
            user_id=user_id,
            role=role,
            permissions=get_permissions_for_role(role),
            mfa_verified=False,
        )
        with pytest.raises(TenancyError) as exc_info:
            ctx.require_permission(Permission.ORG_READ)
        assert exc_info.value.code == "AUTH_MFA_ENROLLMENT_REQUIRED"
        assert exc_info.value.status_code == 403


def test_role_escalation_and_cross_org_access_denied() -> None:
    """Admins cannot invite owners; non-admins cannot invite anyone; non-members fail closed."""
    tenancy = TenancyService()
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    reviewer_id = uuid.uuid4()
    outsider_id = uuid.uuid4()

    org = tenancy.create_organization(
        creator_user_id=owner_id,
        creator_email="owner@example.in",
        creator_mfa_enabled=True,
        payload=OrganizationCreate(name="Acme India Legal"),
    )
    owner_ctx = tenancy.resolve_user_context(
        user_id=owner_id,
        org_id=org.id,
        mfa_verified=True,
    )

    # Owner invites admin and reviewer
    tenancy.invite_member(
        owner_ctx,
        InvitationCreate(email="admin@example.in", role=Role.ADMIN),
    )
    admin_token = tenancy.mailer.sent[-1]["token"]
    from app.tenancy.schemas import InvitationAcceptRequest

    tenancy.accept_invitation(
        user_id=admin_id,
        user_email="admin@example.in",
        user_mfa_enabled=True,
        payload=InvitationAcceptRequest(token=admin_token),
    )

    tenancy.invite_member(
        owner_ctx,
        InvitationCreate(email="reviewer@example.in", role=Role.REVIEWER),
    )
    rev_token = tenancy.mailer.sent[-1]["token"]
    tenancy.accept_invitation(
        user_id=reviewer_id,
        user_email="reviewer@example.in",
        user_mfa_enabled=False,
        payload=InvitationAcceptRequest(token=rev_token),
    )

    admin_ctx = tenancy.resolve_user_context(
        user_id=admin_id,
        org_id=org.id,
        mfa_verified=True,
    )
    reviewer_ctx = tenancy.resolve_user_context(
        user_id=reviewer_id,
        org_id=org.id,
        mfa_verified=False,
    )

    # Admin cannot escalate to Owner
    assert not can_assign_role(Role.ADMIN, Role.OWNER)
    with pytest.raises(TenancyError) as exc_info:
        tenancy.invite_member(
            admin_ctx,
            InvitationCreate(email="escalate@example.in", role=Role.OWNER),
        )
    assert exc_info.value.code == "RBAC_ROLE_ESCALATION_DENIED"

    # Reviewer cannot invite or mutate organization settings
    with pytest.raises(TenancyError) as exc_info2:
        tenancy.invite_member(
            reviewer_ctx,
            InvitationCreate(email="new@example.in", role=Role.MEMBER),
        )
    assert exc_info2.value.code == "RBAC_FORBIDDEN"

    with pytest.raises(TenancyError) as exc_info3:
        tenancy.update_current_organization(
            reviewer_ctx,
            OrganizationUpdate(raw_retention_hours=1),
        )
    assert exc_info3.value.code == "RBAC_FORBIDDEN"

    # Outsider cannot resolve context into Org
    with pytest.raises(TenancyError) as exc_info4:
        tenancy.resolve_user_context(
            user_id=outsider_id,
            org_id=org.id,
            mfa_verified=True,
        )
    assert exc_info4.value.code == "TENANCY_MEMBERSHIP_REQUIRED"

    # Missing org_id fails closed
    with pytest.raises(TenancyError) as exc_info5:
        tenancy.resolve_user_context(
            user_id=owner_id,
            org_id=None,
            mfa_verified=True,
        )
    assert exc_info5.value.code == "TENANCY_CONTEXT_MISSING"
