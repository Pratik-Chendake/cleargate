"""Pydantic v2 schemas for organization workspaces, members, and invitations."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.tenancy.rbac import Role

ComplianceProfile = Literal["india_dpdp", "blind_cv", "legal_privilege", "custom"]
AadhaarMode = Literal["mask_last4", "redact"]


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str | None = Field(default=None, min_length=2, max_length=80, pattern=r"^[a-z0-9-]+$")
    data_region: str = Field(default="in-blr1", pattern=r"^in-(blr1|bom1)$")
    raw_retention_hours: int = Field(default=24, ge=1, le=720)
    sanitized_retention_hours: int = Field(default=24, ge=1, le=2160)
    audit_retention_days: int = Field(default=365, ge=30, le=3650)
    default_compliance_profile: ComplianceProfile = "india_dpdp"


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    raw_retention_hours: int | None = Field(default=None, ge=1, le=720)
    sanitized_retention_hours: int | None = Field(default=None, ge=1, le=2160)
    audit_retention_days: int | None = Field(default=None, ge=30, le=3650)
    default_compliance_profile: ComplianceProfile | None = None
    require_four_eyes_approval: bool | None = None
    paranoid_rasterize_default: bool | None = None
    aadhaar_default_mode: AadhaarMode | None = None


class OrganizationResponse(BaseModel):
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


class MemberResponse(BaseModel):
    member_id: UUID
    user_id: UUID
    email_masked: str
    role: Role
    mfa_enabled: bool
    status: Literal["active", "suspended"]
    joined_at: datetime


class MemberListResponse(BaseModel):
    organization_id: UUID
    items: list[MemberResponse]


class InvitationCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: Role = Role.MEMBER


class InvitationResponse(BaseModel):
    id: UUID
    organization_id: UUID
    email_masked: str
    role: Role
    status: Literal["pending", "accepted", "revoked", "expired"]
    expires_at: datetime
    created_at: datetime


class InvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=16, max_length=512)


class InvitationAcceptResponse(BaseModel):
    organization_id: UUID
    role: Role
    status: Literal["accepted"]
