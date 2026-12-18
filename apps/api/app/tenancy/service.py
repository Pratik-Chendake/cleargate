"""Organization, membership, and invitation service logic."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable
from uuid import UUID, uuid4

import structlog

from app.tenancy.context import TenancyError, TenantContext
from app.tenancy.rbac import Role, can_assign_role, get_permissions_for_role
from app.tenancy.schemas import (
    AadhaarMode,
    ComplianceProfile,
    InvitationAcceptRequest,
    InvitationAcceptResponse,
    InvitationCreate,
    InvitationResponse,
    MemberListResponse,
    MemberResponse,
    OrganizationCreate,
    OrganizationResponse,
    OrganizationUpdate,
)

logger = structlog.get_logger(__name__)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_INVITATION_TTL_HOURS = 72


def mask_email_address(email: str) -> str:
    """Return a zero-raw-PII masked representation of an email address."""
    local, _, domain = email.strip().partition("@")
    if not domain:
        return "***"
    prefix = local[:1] if local else "*"
    return f"{prefix}***@{domain}"


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug[:64] or "workspace"


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass
class OrganizationRecord:
    id: UUID
    name: str
    slug: str
    data_region: str
    kms_key_id: str
    raw_retention_hours: int
    sanitized_retention_hours: int
    audit_retention_days: int
    default_compliance_profile: ComplianceProfile
    require_four_eyes_approval: bool
    paranoid_rasterize_default: bool
    aadhaar_default_mode: AadhaarMode
    created_at: datetime
    updated_at: datetime


@dataclass
class MembershipRecord:
    id: UUID
    organization_id: UUID
    user_id: UUID
    email: str
    role: Role
    mfa_enabled: bool
    status: str = "active"
    joined_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class InvitationRecord:
    id: UUID
    organization_id: UUID
    email: str
    role: Role
    token_hash: str
    invited_by_user_id: UUID
    expires_at: datetime
    created_at: datetime
    accepted_at: datetime | None = None
    revoked_at: datetime | None = None


@runtime_checkable
class InvitationMailer(Protocol):
    """Outbox hook for sending workspace invitation links without leaking raw tokens in API logs."""

    def send_invitation(
        self,
        *,
        email: str,
        organization_id: UUID,
        organization_name: str,
        role: Role,
        raw_token: str,
        expires_at: datetime,
    ) -> None: ...


class InMemoryInvitationMailer:
    """In-memory invitation outbox for unit and integration tests."""

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []

    def send_invitation(
        self,
        *,
        email: str,
        organization_id: UUID,
        organization_name: str,
        role: Role,
        raw_token: str,
        expires_at: datetime,
    ) -> None:
        self.sent.append(
            {
                "email": email,
                "organization_id": str(organization_id),
                "organization_name": organization_name,
                "role": role.value,
                "token": raw_token,
                "expires_at": expires_at.isoformat(),
            }
        )


@runtime_checkable
class TenancyRepository(Protocol):
    """Storage abstraction for organizations, memberships, and invitations."""

    def create_organization(self, org: OrganizationRecord, owner_membership: MembershipRecord) -> None: ...

    def get_organization(self, org_id: UUID) -> OrganizationRecord | None: ...

    def get_organization_by_slug(self, slug: str) -> OrganizationRecord | None: ...

    def update_organization(self, org: OrganizationRecord) -> None: ...

    def list_members(self, org_id: UUID) -> list[MembershipRecord]: ...

    def get_membership(self, org_id: UUID, user_id: UUID) -> MembershipRecord | None: ...

    def list_user_memberships(self, user_id: UUID) -> list[MembershipRecord]: ...

    def upsert_membership(self, membership: MembershipRecord) -> None: ...

    def sync_user_mfa_status(self, user_id: UUID, mfa_enabled: bool) -> None: ...

    def create_invitation(self, invitation: InvitationRecord) -> None: ...

    def get_invitation_by_token_hash(self, token_hash: str) -> InvitationRecord | None: ...

    def update_invitation(self, invitation: InvitationRecord) -> None: ...


class InMemoryTenancyRepository:
    """In-memory tenancy store enforcing tenant-scoped queries."""

    def __init__(self) -> None:
        self._orgs: dict[UUID, OrganizationRecord] = {}
        self._memberships: dict[tuple[UUID, UUID], MembershipRecord] = {}
        self._invitations: dict[str, InvitationRecord] = {}

    def create_organization(self, org: OrganizationRecord, owner_membership: MembershipRecord) -> None:
        self._orgs[org.id] = org
        self._memberships[(org.id, owner_membership.user_id)] = owner_membership

    def get_organization(self, org_id: UUID) -> OrganizationRecord | None:
        return self._orgs.get(org_id)

    def get_organization_by_slug(self, slug: str) -> OrganizationRecord | None:
        for org in self._orgs.values():
            if org.slug == slug:
                return org
        return None

    def update_organization(self, org: OrganizationRecord) -> None:
        self._orgs[org.id] = org

    def list_members(self, org_id: UUID) -> list[MembershipRecord]:
        return [
            m
            for (m_org_id, _), m in self._memberships.items()
            if m_org_id == org_id
        ]

    def get_membership(self, org_id: UUID, user_id: UUID) -> MembershipRecord | None:
        return self._memberships.get((org_id, user_id))

    def list_user_memberships(self, user_id: UUID) -> list[MembershipRecord]:
        return [m for (_, m_user_id), m in self._memberships.items() if m_user_id == user_id]

    def upsert_membership(self, membership: MembershipRecord) -> None:
        self._memberships[(membership.organization_id, membership.user_id)] = membership

    def sync_user_mfa_status(self, user_id: UUID, mfa_enabled: bool) -> None:
        for (_, m_user_id), m in self._memberships.items():
            if m_user_id == user_id:
                m.mfa_enabled = mfa_enabled

    def create_invitation(self, invitation: InvitationRecord) -> None:
        self._invitations[invitation.token_hash] = invitation

    def get_invitation_by_token_hash(self, token_hash: str) -> InvitationRecord | None:
        return self._invitations.get(token_hash)

    def update_invitation(self, invitation: InvitationRecord) -> None:
        self._invitations[invitation.token_hash] = invitation


class TenancyService:
    """Service layer for multi-tenant workspaces, RBAC membership, and invitations."""

    def __init__(
        self,
        repository: TenancyRepository | None = None,
        mailer: InvitationMailer | None = None,
    ) -> None:
        self._repo = repository or InMemoryTenancyRepository()
        self._mailer = mailer or InMemoryInvitationMailer()

    @property
    def repository(self) -> TenancyRepository:
        return self._repo

    @property
    def mailer(self) -> InvitationMailer:
        return self._mailer

    @staticmethod
    def _to_org_response(org: OrganizationRecord) -> OrganizationResponse:
        return OrganizationResponse(
            id=org.id,
            name=org.name,
            slug=org.slug,
            data_region=org.data_region,
            kms_key_id=org.kms_key_id,
            raw_retention_hours=org.raw_retention_hours,
            sanitized_retention_hours=org.sanitized_retention_hours,
            audit_retention_days=org.audit_retention_days,
            default_compliance_profile=org.default_compliance_profile,
            require_four_eyes_approval=org.require_four_eyes_approval,
            paranoid_rasterize_default=org.paranoid_rasterize_default,
            aadhaar_default_mode=org.aadhaar_default_mode,
            created_at=org.created_at,
            updated_at=org.updated_at,
        )

    def create_organization(
        self,
        *,
        creator_user_id: UUID,
        creator_email: str,
        creator_mfa_enabled: bool,
        payload: OrganizationCreate,
    ) -> OrganizationResponse:
        now = datetime.now(UTC)
        org_id = uuid4()
        base_slug = payload.slug or _slugify(payload.name)
        slug = base_slug
        if self._repo.get_organization_by_slug(slug) is not None:
            slug = f"{base_slug[:55]}-{str(org_id)[:8]}"

        org = OrganizationRecord(
            id=org_id,
            name=payload.name.strip(),
            slug=slug,
            data_region=payload.data_region,
            kms_key_id=f"alias/cleargate-org-{org_id}",
            raw_retention_hours=payload.raw_retention_hours,
            sanitized_retention_hours=payload.sanitized_retention_hours,
            audit_retention_days=payload.audit_retention_days,
            default_compliance_profile=payload.default_compliance_profile,
            require_four_eyes_approval=False,
            paranoid_rasterize_default=False,
            aadhaar_default_mode="mask_last4",
            created_at=now,
            updated_at=now,
        )
        owner_membership = MembershipRecord(
            id=uuid4(),
            organization_id=org_id,
            user_id=creator_user_id,
            email=creator_email.strip().lower(),
            role=Role.OWNER,
            mfa_enabled=creator_mfa_enabled,
            status="active",
            joined_at=now,
        )
        self._repo.create_organization(org, owner_membership)
        logger.info("tenancy.org_created", org_id=str(org_id), creator_id=str(creator_user_id))
        return self._to_org_response(org)

    def get_current_organization(self, ctx: TenantContext) -> OrganizationResponse:
        ctx.require_permission("org:read")
        org = self._repo.get_organization(ctx.org_id)
        if org is None:
            raise TenancyError(
                "Organization not found.",
                code="ORG_NOT_FOUND",
                status_code=404,
            )
        return self._to_org_response(org)

    def update_current_organization(
        self, ctx: TenantContext, payload: OrganizationUpdate
    ) -> OrganizationResponse:
        ctx.require_permission("org:update")
        org = self._repo.get_organization(ctx.org_id)
        if org is None:
            raise TenancyError(
                "Organization not found.",
                code="ORG_NOT_FOUND",
                status_code=404,
            )

        if payload.name is not None:
            org.name = payload.name.strip()
        if payload.raw_retention_hours is not None:
            org.raw_retention_hours = payload.raw_retention_hours
        if payload.sanitized_retention_hours is not None:
            org.sanitized_retention_hours = payload.sanitized_retention_hours
        if payload.audit_retention_days is not None:
            org.audit_retention_days = payload.audit_retention_days
        if payload.default_compliance_profile is not None:
            org.default_compliance_profile = payload.default_compliance_profile
        if payload.require_four_eyes_approval is not None:
            org.require_four_eyes_approval = payload.require_four_eyes_approval
        if payload.paranoid_rasterize_default is not None:
            org.paranoid_rasterize_default = payload.paranoid_rasterize_default
        if payload.aadhaar_default_mode is not None:
            org.aadhaar_default_mode = payload.aadhaar_default_mode
        org.updated_at = datetime.now(UTC)

        self._repo.update_organization(org)
        logger.info(
            "tenancy.org_updated",
            org_id=str(ctx.org_id),
            actor_id=str(ctx.user_id),
        )
        return self._to_org_response(org)

    def list_members(self, ctx: TenantContext) -> MemberListResponse:
        ctx.require_permission("members:read")
        members = self._repo.list_members(ctx.org_id)
        items = [
            MemberResponse(
                member_id=m.id,
                user_id=m.user_id,
                email_masked=mask_email_address(m.email),
                role=m.role,
                mfa_enabled=m.mfa_enabled,
                status="active" if m.status == "active" else "suspended",
                joined_at=m.joined_at,
            )
            for m in members
        ]
        return MemberListResponse(organization_id=ctx.org_id, items=items)

    def invite_member(
        self, ctx: TenantContext, payload: InvitationCreate
    ) -> InvitationResponse:
        ctx.require_permission("members:invite")
        email_norm = payload.email.strip().lower()
        if not _EMAIL_RE.match(email_norm):
            raise TenancyError(
                "Invalid email address for invitation.",
                code="TENANCY_INVALID_EMAIL",
                status_code=422,
            )
        if payload.role == Role.OWNER or not can_assign_role(ctx.role, payload.role):
            raise TenancyError(
                f"Role '{ctx.role.value}' cannot invite role '{payload.role.value}'.",
                code="RBAC_ROLE_ESCALATION_DENIED",
                status_code=403,
            )

        org = self._repo.get_organization(ctx.org_id)
        if org is None:
            raise TenancyError("Organization not found.", code="ORG_NOT_FOUND", status_code=404)

        now = datetime.now(UTC)
        expires_at = now + timedelta(hours=_INVITATION_TTL_HOURS)
        raw_token = secrets.token_urlsafe(32)
        invitation = InvitationRecord(
            id=uuid4(),
            organization_id=ctx.org_id,
            email=email_norm,
            role=payload.role,
            token_hash=_hash_token(raw_token),
            invited_by_user_id=ctx.user_id,
            expires_at=expires_at,
            created_at=now,
        )
        self._repo.create_invitation(invitation)
        self._mailer.send_invitation(
            email=email_norm,
            organization_id=ctx.org_id,
            organization_name=org.name,
            role=payload.role,
            raw_token=raw_token,
            expires_at=expires_at,
        )
        logger.info(
            "tenancy.invitation_issued",
            org_id=str(ctx.org_id),
            invitation_id=str(invitation.id),
            role=payload.role.value,
        )
        return InvitationResponse(
            id=invitation.id,
            organization_id=ctx.org_id,
            email_masked=mask_email_address(email_norm),
            role=invitation.role,
            status="pending",
            expires_at=expires_at,
            created_at=now,
        )

    def accept_invitation(
        self,
        *,
        user_id: UUID,
        user_email: str,
        user_mfa_enabled: bool,
        payload: InvitationAcceptRequest,
    ) -> InvitationAcceptResponse:
        token_hash = _hash_token(payload.token)
        invitation = self._repo.get_invitation_by_token_hash(token_hash)
        if invitation is None:
            raise TenancyError(
                "Invitation token is invalid.",
                code="INVITATION_INVALID",
                status_code=404,
            )
        if invitation.revoked_at is not None or invitation.accepted_at is not None:
            raise TenancyError(
                "Invitation has already been used or revoked.",
                code="INVITATION_CONSUMED",
                status_code=409,
            )
        now = datetime.now(UTC)
        if invitation.expires_at <= now:
            raise TenancyError(
                "Invitation has expired.",
                code="INVITATION_EXPIRED",
                status_code=410,
            )
        if user_email.strip().lower() != invitation.email:
            raise TenancyError(
                "Invitation email does not match authenticated account.",
                code="INVITATION_EMAIL_MISMATCH",
                status_code=403,
            )

        membership = MembershipRecord(
            id=uuid4(),
            organization_id=invitation.organization_id,
            user_id=user_id,
            email=invitation.email,
            role=invitation.role,
            mfa_enabled=user_mfa_enabled,
            status="active",
            joined_at=now,
        )
        invitation.accepted_at = now
        self._repo.upsert_membership(membership)
        self._repo.update_invitation(invitation)
        logger.info(
            "tenancy.invitation_accepted",
            org_id=str(invitation.organization_id),
            user_id=str(user_id),
            role=invitation.role.value,
        )
        return InvitationAcceptResponse(
            organization_id=invitation.organization_id,
            role=invitation.role,
            status="accepted",
        )

    def resolve_user_context(
        self,
        *,
        user_id: UUID,
        org_id: UUID | None,
        mfa_verified: bool,
        request_id: str = "",
    ) -> TenantContext:
        """Build a TenantContext for a user + organization, failing closed if not a member."""
        if org_id is None:
            raise TenancyError(
                "No active organization workspace selected.",
                code="TENANCY_CONTEXT_MISSING",
                status_code=403,
            )
        membership = self._repo.get_membership(org_id, user_id)
        if membership is None or membership.status != "active":
            raise TenancyError(
                "User is not an active member of the requested organization.",
                code="TENANCY_MEMBERSHIP_REQUIRED",
                status_code=403,
            )
        return TenantContext(
            org_id=org_id,
            user_id=user_id,
            role=membership.role,
            permissions=get_permissions_for_role(membership.role),
            mfa_verified=mfa_verified,
            request_id=request_id,
        )
