"""SQLAlchemy 2 declarative ORM models for all 24 privacy-core tables."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Double,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base declarative class for all privacy-core database models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class TenantMixin:
    """Mixin enforcing non-null organization_id foreign key on every tenant-scoped table."""

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )


class Organization(Base):
    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint("raw_doc_ttl_hours >= 1 AND raw_doc_ttl_hours <= 720", name="raw_ttl_range"),
        CheckConstraint(
            "sanitized_doc_ttl_hours >= 1 AND sanitized_doc_ttl_hours <= 8760",
            name="sanitized_ttl_range",
        ),
        CheckConstraint("status IN ('active', 'suspended', 'deleted')", name="org_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    data_residency_region: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'in-blr1'")
    )
    raw_doc_ttl_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("24")
    )
    sanitized_doc_ttl_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("168")
    )
    default_compliance_profile: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default=text("'india_dpdp'")
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'active'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        Index("ix_users_email_lower", func.lower("email"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    email_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    totp_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    token_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    refresh_family_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    refresh_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Permission(Base):
    __tablename__ = "permissions"

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    code: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RolePermission(Base):
    __tablename__ = "role_permissions"

    role_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True
    )
    permission_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OrganizationMember(TenantMixin, Base):
    __tablename__ = "organization_members"
    __table_args__ = (
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'removed')", name="member_status"
        ),
        UniqueConstraint("organization_id", "user_id", name="uq_org_members_org_user"),
        Index("ix_organization_members_org_role", "organization_id", "role_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    invited_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'active'")
    )
    invitation_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    invitation_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    joined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class TenantKmsKey(TenantMixin, Base):
    __tablename__ = "tenant_kms_keys"
    __table_args__ = (
        CheckConstraint(
            "kms_provider IN ('aws_kms_mumbai', 'local_dev_kms')", name="kms_provider"
        ),
        CheckConstraint("key_version >= 1", name="kms_key_version_pos"),
        CheckConstraint(
            "status IN ('active', 'rotating', 'retired', 'revoked')", name="kms_key_status"
        ),
        Index(
            "ix_tenant_kms_keys_org_status_ver",
            "organization_id",
            "status",
            text("key_version DESC"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    kms_provider: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'aws_kms_mumbai'")
    )
    kms_key_arn: Mapped[str] = mapped_column(String(512), nullable=False)
    encrypted_dek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    algorithm: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'AES-256-GCM'")
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'active'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Document(TenantMixin, Base):
    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending_upload', 'uploaded', 'extracting', 'ready_for_review', "
            "'sanitizing', 'sanitized', 'failed', 'purged')",
            name="document_status",
        ),
        CheckConstraint("page_count >= 0", name="document_page_count_nonneg"),
        Index(
            "ix_documents_org_created_id",
            "organization_id",
            text("created_at DESC"),
            text("id DESC"),
        ),
        Index("ix_documents_org_status", "organization_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    uploaded_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False)
    doc_category: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default=text("'general'")
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'pending_upload'")
    )
    active_version_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), nullable=True
    )
    page_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DocumentVersion(TenantMixin, Base):
    __tablename__ = "document_versions"
    __table_args__ = (
        CheckConstraint("version_number >= 1", name="version_number_pos"),
        CheckConstraint("version_kind IN ('raw', 'normalized', 'sanitized')", name="version_kind"),
        CheckConstraint(
            "(storage_object_key LIKE (organization_id::text || '/%') "
            "OR storage_object_key LIKE ('/' || organization_id::text || '/%')) "
            "AND position('..' in storage_object_key) = 0",
            name="storage_object_key_tenant_prefix",
        ),
        CheckConstraint("sha256_hex ~ '^[a-f0-9]{64}$'", name="sha256_hex_format"),
        CheckConstraint("byte_size >= 0", name="byte_size_nonneg"),
        CheckConstraint("page_count >= 1", name="page_count_pos"),
        UniqueConstraint(
            "organization_id", "document_id", "version_number", name="uq_doc_versions_org_doc_ver"
        ),
        Index("ix_document_versions_org_key", "organization_id", "storage_object_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    version_kind: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'raw'")
    )
    storage_object_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    sha256_hex: Mapped[str] = mapped_column(String(64), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    page_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    hidden_layers_found: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DocumentProcessingJob(TenantMixin, Base):
    __tablename__ = "document_processing_jobs"
    __table_args__ = (
        CheckConstraint(
            "job_type IN ('extract_detect', 'sanitize_verify', 'purge')", name="job_type"
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="job_status",
        ),
        CheckConstraint("attempt_count >= 0", name="attempt_count_nonneg"),
        Index(
            "ix_document_processing_jobs_org_doc",
            "organization_id",
            "document_id",
            text("created_at DESC"),
        ),
        Index(
            "uq_document_processing_jobs_org_idem",
            "organization_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False
    )
    document_version_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("document_versions.id", ondelete="CASCADE"), nullable=False
    )
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'queued'")
    )
    procrastinate_job_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    idempotency_key: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(String(512), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DetectedEntity(TenantMixin, Base):
    """Zero raw PII entity spans + manual redaction boxes."""

    __tablename__ = "detected_entities"
    __table_args__ = (
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="confidence_range"),
        CheckConstraint("page_number >= 1", name="page_number_pos"),
        CheckConstraint("char_start >= 0 AND char_end >= char_start", name="char_offsets"),
        CheckConstraint(
            "bbox_x0 >= 0.0 AND bbox_x0 <= 1.0 AND bbox_y0 >= 0.0 AND bbox_y0 <= 1.0 "
            "AND bbox_x1 >= bbox_x0 AND bbox_x1 <= 1.0 AND bbox_y1 >= bbox_y0 AND bbox_y1 <= 1.0",
            name="bbox_normalized",
        ),
        CheckConstraint("char_length(masked_preview) <= 128", name="masked_preview_len"),
        CheckConstraint("value_hmac ~ '^[a-f0-9]{64}$'", name="value_hmac_hex"),
        CheckConstraint(
            "recommended_action IN ('REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE')",
            name="recommended_action",
        ),
        CheckConstraint(
            "user_action_override IS NULL OR user_action_override IN "
            "('REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE')",
            name="user_action_override",
        ),
        Index(
            "ix_detected_entities_org_doc_page",
            "organization_id",
            "document_id",
            "page_number",
            "id",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False
    )
    document_version_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("document_versions.id", ondelete="CASCADE"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_source: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    page_number: Mapped[int] = mapped_column(Integer, nullable=False)
    char_start: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    char_end: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    bbox_x0: Mapped[float] = mapped_column(Double, nullable=False)
    bbox_y0: Mapped[float] = mapped_column(Double, nullable=False)
    bbox_x1: Mapped[float] = mapped_column(Double, nullable=False)
    bbox_y1: Mapped[float] = mapped_column(Double, nullable=False)
    masked_preview: Mapped[str] = mapped_column(String(128), nullable=False)
    value_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    recommended_action: Mapped[str] = mapped_column(String(32), nullable=False)
    user_action_override: Mapped[str | None] = mapped_column(String(32), nullable=True)
    requires_human_attention: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    is_manual_box: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    overridden_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    overridden_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PrivacyPolicy(TenantMixin, Base):
    __tablename__ = "privacy_policies"
    __table_args__ = (
        CheckConstraint("version >= 1", name="policy_version_pos"),
        CheckConstraint(
            "default_action IN ('BLOCK', 'REQUIRE_APPROVAL', 'REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'ALLOW')",
            name="policy_default_action",
        ),
        UniqueConstraint("organization_id", "name", "version", name="uq_privacy_policies_org_name_ver"),
        Index("ix_privacy_policies_org_active", "organization_id", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    compliance_profile: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default=text("'india_dpdp'")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    default_action: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'REDACT'")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PolicyRule(TenantMixin, Base):
    __tablename__ = "policy_rules"
    __table_args__ = (
        CheckConstraint(
            "action IN ('BLOCK', 'REQUIRE_APPROVAL', 'REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'ALLOW')",
            name="rule_action",
        ),
        CheckConstraint("min_confidence >= 0.0 AND min_confidence <= 1.0", name="rule_min_conf"),
        Index("ix_policy_rules_org_policy_prio", "organization_id", "policy_id", "priority"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    policy_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("privacy_policies.id", ondelete="CASCADE"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("100"))
    min_confidence: Mapped[Decimal] = mapped_column(
        Numeric(5, 4), nullable=False, server_default=text("0.5000")
    )
    custom_regex: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SanitizationOperation(TenantMixin, Base):
    """Strictly append-only sanitization operation state log."""

    __tablename__ = "sanitization_operations"
    __table_args__ = (
        CheckConstraint("output_format IN ('pdf', 'docx', 'xlsx', 'txt')", name="output_format"),
        CheckConstraint("aadhaar_mode IN ('mask_last4', 'redact')", name="aadhaar_mode"),
        CheckConstraint(
            "status IN ('queued', 'running', 'verified', 'verification_failed', 'failed')",
            name="sanitization_status",
        ),
        CheckConstraint(
            "output_sha256 IS NULL OR output_sha256 ~ '^[a-f0-9]{64}$'", name="output_sha256_hex"
        ),
        CheckConstraint(
            "certificate_sha256 IS NULL OR certificate_sha256 ~ '^[a-f0-9]{64}$'",
            name="certificate_sha256_hex",
        ),
        UniqueConstraint(
            "organization_id", "operation_id", "status", name="uq_sanitization_ops_org_op_status"
        ),
        Index(
            "ix_sanitization_operations_org_op_created",
            "organization_id",
            "operation_id",
            text("created_at DESC"),
        ),
        Index(
            "ix_sanitization_operations_org_doc_created",
            "organization_id",
            "document_id",
            text("created_at DESC"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    operation_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), nullable=False, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False
    )
    source_version_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("document_versions.id", ondelete="RESTRICT"), nullable=False
    )
    output_version_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("document_versions.id", ondelete="RESTRICT"), nullable=True
    )
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("privacy_policies.id", ondelete="SET NULL"), nullable=True
    )
    initiated_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    idempotency_key: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    output_format: Mapped[str] = mapped_column(String(16), nullable=False)
    paranoid_rasterize_all_pages: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    aadhaar_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'mask_last4'")
    )
    burn_labels: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    include_certificate: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pages_rasterized: Mapped[list[int]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    entity_counts: Mapped[dict[str, int]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    verification_report: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    certificate_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ApprovalRequest(TenantMixin, Base):
    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by",
            name="four_eyes",
        ),
        CheckConstraint(
            "(status = 'pending' AND decided_by IS NULL AND decided_at IS NULL) "
            "OR (status IN ('approved', 'rejected') AND decided_by IS NOT NULL AND decided_at IS NOT NULL) "
            "OR (status IN ('cancelled', 'expired'))",
            name="decision_fields",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired')",
            name="approval_status",
        ),
        Index(
            "ix_approval_requests_org_status_req",
            "organization_id",
            "status",
            text("requested_at DESC"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="CASCADE"), nullable=False
    )
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("privacy_policies.id", ondelete="SET NULL"), nullable=True
    )
    requested_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    reason: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'pending'")
    )
    decision_note: Mapped[str | None] = mapped_column(String(512), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ProviderConnection(TenantMixin, Base):
    __tablename__ = "provider_connections"
    __table_args__ = (
        CheckConstraint(
            "provider_type IN ('openai', 'anthropic', 'gemini', 'azure_openai', 'bedrock_mumbai', 'local_vllm')",
            name="provider_type",
        ),
        Index(
            "ix_provider_connections_org_type_enabled",
            "organization_id",
            "provider_type",
            "is_enabled",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    provider_type: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    endpoint_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    region: Mapped[str] = mapped_column(
        String(64), nullable=False, server_default=text("'ap-south-1'")
    )
    encrypted_api_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kms_key_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("tenant_kms_keys.id", ondelete="RESTRICT"), nullable=False
    )
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ApiKey(TenantMixin, Base):
    __tablename__ = "api_keys"
    __table_args__ = (
        CheckConstraint("key_hash ~ '^[a-f0-9]{64}$'", name="key_hash_hex"),
        Index(
            "ix_api_keys_org_revoked_created",
            "organization_id",
            "revoked_at",
            text("created_at DESC"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    scopes: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class GatewayRequest(TenantMixin, Base):
    """Range-partitioned by created_at."""

    __tablename__ = "gateway_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('allowed', 'blocked', 'approval_required', 'completed', 'failed')",
            name="gateway_status",
        ),
        CheckConstraint(
            "prompt_tokens >= 0 AND completion_tokens >= 0 AND entities_redacted >= 0 "
            "AND entities_pseudonymized >= 0 AND latency_ms >= 0",
            name="gateway_nonneg",
        ),
        Index("ix_gateway_requests_org_created", "organization_id", text("created_at DESC")),
        {"postgresql_partition_by": "RANGE (created_at)"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True, server_default=func.now()
    )
    provider_connection_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("provider_connections.id", ondelete="SET NULL"),
        nullable=True,
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    document_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("documents.id", ondelete="SET NULL"), nullable=True
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    completion_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    entities_redacted: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    entities_pseudonymized: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))


class PseudonymMapping(TenantMixin, Base):
    __tablename__ = "pseudonym_mappings"
    __table_args__ = (
        CheckConstraint(
            "UPPER(entity_type) NOT IN "
            "('AADHAAR', 'AADHAAR_NUMBER', 'PASSWORD', 'CVV', 'API_KEY', 'PRIVATE_KEY')",
            name="forbidden_entity_types",
        ),
        CheckConstraint("value_hmac ~ '^[a-f0-9]{64}$'", name="value_hmac_hex"),
        CheckConstraint("octet_length(nonce) = 12", name="nonce_96bit"),
        UniqueConstraint("organization_id", "scope_id", "token", name="uq_pseudonym_org_scope_token"),
        Index(
            "ix_pseudonym_mappings_org_scope_hmac", "organization_id", "scope_id", "value_hmac"
        ),
        Index("ix_pseudonym_mappings_org_expires", "organization_id", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    scope_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    token: Mapped[str] = mapped_column(String(128), nullable=False)
    value_hmac: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_value: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    aad_context: Mapped[str] = mapped_column(String(512), nullable=False)
    kms_key_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("tenant_kms_keys.id", ondelete="RESTRICT"), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditEvent(TenantMixin, Base):
    """Monthly range-partitioned immutable hash-chained audit log (zero raw PII)."""

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('user', 'api_key', 'system', 'worker')", name="actor_type"
        ),
        CheckConstraint("event_hash ~ '^[a-f0-9]{64}$'", name="event_hash_hex"),
        CheckConstraint("prev_event_hash ~ '^[a-f0-9]{64}$'", name="prev_event_hash_hex"),
        Index(
            "ix_audit_events_org_created_id",
            "organization_id",
            text("created_at DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_audit_events_org_type_created",
            "organization_id",
            "event_type",
            text("created_at DESC"),
        ),
        {"postgresql_partition_by": "RANGE (created_at)"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True, server_default=func.now()
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'user'")
    )
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address_hmac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    prev_event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class SubscriptionPlan(Base):
    __tablename__ = "subscription_plans"
    __table_args__ = (
        CheckConstraint("monthly_price_inr_paise >= 0", name="price_nonneg"),
        CheckConstraint("monthly_doc_limit > 0 AND monthly_page_limit > 0", name="limits_pos"),
        CheckConstraint("max_seats > 0", name="max_seats_pos"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    monthly_price_inr_paise: Mapped[int] = mapped_column(Integer, nullable=False)
    monthly_doc_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    monthly_page_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    max_seats: Mapped[int] = mapped_column(Integer, nullable=False)
    retention_max_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("168")
    )
    features: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OrganizationSubscription(TenantMixin, Base):
    __tablename__ = "organization_subscriptions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('trialing', 'active', 'past_due', 'cancelled', 'paused')",
            name="sub_status",
        ),
        CheckConstraint(
            "billing_provider IN ('razorpay', 'stripe', 'manual')",
            name="billing_provider",
        ),
        Index(
            "uq_org_subscriptions_active_org",
            "organization_id",
            unique=True,
            postgresql_where=text("status IN ('trialing', 'active', 'past_due')"),
        ),
        Index(
            "ix_org_subscriptions_org_period_end",
            "organization_id",
            text("current_period_end DESC"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    plan_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("subscription_plans.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'active'")
    )
    billing_provider: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'razorpay'")
    )
    external_subscription_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    current_period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    current_period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cancel_at_period_end: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class UsageMeter(TenantMixin, Base):
    __tablename__ = "usage_meters"
    __table_args__ = (
        CheckConstraint(
            "docs_processed >= 0 AND pages_processed >= 0 AND bytes_uploaded >= 0 "
            "AND redactions_executed >= 0",
            name="usage_nonneg",
        ),
        UniqueConstraint("organization_id", "period_month", name="uq_usage_meters_org_month"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    period_month: Mapped[date] = mapped_column(Date, nullable=False)
    docs_processed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    pages_processed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    bytes_uploaded: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    redactions_executed: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class BillingEvent(TenantMixin, Base):
    __tablename__ = "billing_events"
    __table_args__ = (
        Index("ix_billing_events_org_created", "organization_id", text("created_at DESC")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    subscription_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("organization_subscriptions.id", ondelete="SET NULL"),
        nullable=True,
    )
    provider: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'razorpay'")
    )
    external_event_id: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    amount_inr_paise: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    currency: Mapped[str] = mapped_column(String(3), nullable=False, server_default=text("'INR'"))
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
