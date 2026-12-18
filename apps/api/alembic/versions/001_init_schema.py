"""Initial multi-tenant schema, dual roles, RLS policies, partitions, and RBAC/plan seeds.

Revision ID: 001_init_schema
Revises:
Create Date: 2026-12-18 05:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op
from app.db.rls import (
    APP_CURRENT_ORG_ID_FN_SQL,
    APPEND_ONLY_TABLES,
    IMMUTABLE_ROW_TRIGGER_FN_SQL,
    TENANT_SCOPED_TABLES,
    attach_append_only_protection_sql,
    enable_force_rls_sql,
    monthly_partition_sql,
)
from app.db.roles import BOOTSTRAP_ROLES_SQL, build_grant_runtime_privileges_sql

revision: str = "001_init_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ALL_TABLES: tuple[str, ...] = (
    "organizations",
    "users",
    "roles",
    "permissions",
    "role_permissions",
    "subscription_plans",
    "organization_members",
    "tenant_kms_keys",
    "documents",
    "document_versions",
    "document_processing_jobs",
    "detected_entities",
    "privacy_policies",
    "policy_rules",
    "sanitization_operations",
    "approval_requests",
    "provider_connections",
    "api_keys",
    "gateway_requests",
    "pseudonym_mappings",
    "audit_events",
    "organization_subscriptions",
    "usage_meters",
    "billing_events",
)


def _create_monthly_partitions(table_name: str, start_year: int = 2026, end_year: int = 2027) -> None:
    for year in range(start_year, end_year + 1):
        for month in range(1, 13):
            op.execute(monthly_partition_sql(table_name, year, month))
    op.execute(f"CREATE TABLE IF NOT EXISTS {table_name}_default PARTITION OF {table_name} DEFAULT;")


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")

    # 1. Dual roles (app_migrator + app_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS)
    op.execute(BOOTSTRAP_ROLES_SQL)

    # 2. Fail-closed tenant context helper & append-only trigger function
    op.execute(APP_CURRENT_ORG_ID_FN_SQL)
    op.execute(IMMUTABLE_ROW_TRIGGER_FN_SQL)

    # 3. Core global & root tables
    op.create_table(
        "organizations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("slug", sa.String(120), nullable=False, unique=True),
        sa.Column(
            "data_residency_region",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'in-blr1'"),
        ),
        sa.Column(
            "raw_doc_ttl_hours",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("24"),
        ),
        sa.Column(
            "sanitized_doc_ttl_hours",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("168"),
        ),
        sa.Column(
            "default_compliance_profile",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'india_dpdp'"),
        ),
        sa.Column(
            "status",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "raw_doc_ttl_hours >= 1 AND raw_doc_ttl_hours <= 720",
            name="ck_organizations_raw_ttl_range",
        ),
        sa.CheckConstraint(
            "sanitized_doc_ttl_hours >= 1 AND sanitized_doc_ttl_hours <= 8760",
            name="ck_organizations_sanitized_ttl_range",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'suspended', 'deleted')",
            name="ck_organizations_org_status",
        ),
    )

    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("full_name", sa.String(255), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "email_verified",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "mfa_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("totp_secret_encrypted", sa.LargeBinary(), nullable=True),
        sa.Column(
            "token_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("refresh_family_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("refresh_token_hash", sa.String(128), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.execute("CREATE UNIQUE INDEX ix_users_email_lower ON users (lower(email));")

    op.create_table(
        "roles",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "permissions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("code", sa.String(128), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "role_permissions",
        sa.Column(
            "role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("roles.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "permission_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("permissions.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "subscription_plans",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("code", sa.String(64), nullable=False, unique=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("monthly_price_inr_paise", sa.Integer(), nullable=False),
        sa.Column("monthly_doc_limit", sa.Integer(), nullable=False),
        sa.Column("monthly_page_limit", sa.Integer(), nullable=False),
        sa.Column("max_seats", sa.Integer(), nullable=False),
        sa.Column(
            "retention_max_hours",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("168"),
        ),
        sa.Column(
            "features",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "monthly_price_inr_paise >= 0", name="ck_subscription_plans_price_nonneg"
        ),
        sa.CheckConstraint(
            "monthly_doc_limit > 0 AND monthly_page_limit > 0",
            name="ck_subscription_plans_limits_pos",
        ),
        sa.CheckConstraint("max_seats > 0", name="ck_subscription_plans_max_seats_pos"),
    )

    # 4. Tenant-scoped tables (every table has organization_id UUID NOT NULL + leading index)
    op.create_table(
        "organization_members",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("roles.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "invited_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "status",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column("invitation_token_hash", sa.String(128), nullable=True),
        sa.Column("invitation_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'removed')",
            name="ck_organization_members_member_status",
        ),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_org_members_org_user"),
    )
    op.create_index(
        "ix_organization_members_org_role",
        "organization_members",
        ["organization_id", "role_id"],
    )

    op.create_table(
        "tenant_kms_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "kms_provider",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'aws_kms_mumbai'"),
        ),
        sa.Column("kms_key_arn", sa.String(512), nullable=False),
        sa.Column("encrypted_dek", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "algorithm",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'AES-256-GCM'"),
        ),
        sa.Column("status", sa.String(32), nullable=False, server_default=sa.text("'active'")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kms_provider IN ('aws_kms_mumbai', 'local_dev_kms')",
            name="ck_tenant_kms_keys_provider",
        ),
        sa.CheckConstraint("key_version >= 1", name="ck_tenant_kms_keys_version_pos"),
        sa.CheckConstraint(
            "status IN ('active', 'rotating', 'retired', 'revoked')",
            name="ck_tenant_kms_keys_status",
        ),
    )
    op.execute(
        "CREATE INDEX ix_tenant_kms_keys_org_status_ver "
        "ON tenant_kms_keys (organization_id, status, key_version DESC);"
    )

    op.create_table(
        "documents",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "uploaded_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("original_filename", sa.String(512), nullable=False),
        sa.Column("mime_type", sa.String(128), nullable=False),
        sa.Column(
            "doc_category",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'general'"),
        ),
        sa.Column(
            "status",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'pending_upload'"),
        ),
        sa.Column("active_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("page_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "status IN ('pending_upload', 'uploaded', 'extracting', 'ready_for_review', "
            "'sanitizing', 'sanitized', 'failed', 'purged')",
            name="ck_documents_status",
        ),
        sa.CheckConstraint("page_count >= 0", name="ck_documents_page_count_nonneg"),
    )
    op.execute(
        "CREATE INDEX ix_documents_org_created_id "
        "ON documents (organization_id, created_at DESC, id DESC);"
    )
    op.create_index("ix_documents_org_status", "documents", ["organization_id", "status"])

    op.create_table(
        "document_versions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column(
            "version_kind",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'raw'"),
        ),
        sa.Column("storage_object_key", sa.String(1024), nullable=False),
        sa.Column("sha256_hex", sa.String(64), nullable=False),
        sa.Column("byte_size", sa.BigInteger(), nullable=False),
        sa.Column("page_count", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "hidden_layers_found",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("version_number >= 1", name="ck_document_versions_version_pos"),
        sa.CheckConstraint(
            "version_kind IN ('raw', 'normalized', 'sanitized')",
            name="ck_document_versions_kind",
        ),
        sa.CheckConstraint(
            "(storage_object_key LIKE (organization_id::text || '/%') "
            "OR storage_object_key LIKE ('/' || organization_id::text || '/%')) "
            "AND position('..' in storage_object_key) = 0",
            name="ck_document_versions_storage_object_key_tenant_prefix",
        ),
        sa.CheckConstraint(
            "sha256_hex ~ '^[a-f0-9]{64}$'", name="ck_document_versions_sha256_hex"
        ),
        sa.CheckConstraint("byte_size >= 0", name="ck_document_versions_byte_size_nonneg"),
        sa.CheckConstraint("page_count >= 1", name="ck_document_versions_page_count_pos"),
        sa.UniqueConstraint(
            "organization_id",
            "document_id",
            "version_number",
            name="uq_doc_versions_org_doc_ver",
        ),
    )
    op.create_index(
        "ix_document_versions_org_key",
        "document_versions",
        ["organization_id", "storage_object_key"],
    )
    op.execute(
        "ALTER TABLE documents ADD CONSTRAINT fk_documents_active_version "
        "FOREIGN KEY (active_version_id) REFERENCES document_versions(id) "
        "ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED;"
    )

    op.create_table(
        "document_processing_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_version_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("document_versions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("job_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default=sa.text("'queued'")),
        sa.Column("procrastinate_job_id", sa.BigInteger(), nullable=True),
        sa.Column("idempotency_key", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column("error_summary", sa.String(512), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "job_type IN ('extract_detect', 'sanitize_verify', 'purge')",
            name="ck_document_processing_jobs_job_type",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="ck_document_processing_jobs_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_document_processing_jobs_attempts"),
    )
    op.execute(
        "CREATE INDEX ix_document_processing_jobs_org_doc "
        "ON document_processing_jobs (organization_id, document_id, created_at DESC);"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_document_processing_jobs_org_idem "
        "ON document_processing_jobs (organization_id, idempotency_key) "
        "WHERE idempotency_key IS NOT NULL;"
    )

    op.create_table(
        "detected_entities",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_version_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("document_versions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_type", sa.String(64), nullable=False),
        sa.Column("detector_source", sa.String(64), nullable=False),
        sa.Column("confidence", sa.Numeric(5, 4), nullable=False),
        sa.Column("page_number", sa.Integer(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("char_end", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("bbox_x0", sa.Double(), nullable=False),
        sa.Column("bbox_y0", sa.Double(), nullable=False),
        sa.Column("bbox_x1", sa.Double(), nullable=False),
        sa.Column("bbox_y1", sa.Double(), nullable=False),
        sa.Column("masked_preview", sa.String(128), nullable=False),
        sa.Column("value_hmac", sa.String(64), nullable=False),
        sa.Column("recommended_action", sa.String(32), nullable=False),
        sa.Column("user_action_override", sa.String(32), nullable=True),
        sa.Column(
            "requires_human_attention",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "is_manual_box",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "overridden_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("overridden_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_detected_entities_confidence_range",
        ),
        sa.CheckConstraint("page_number >= 1", name="ck_detected_entities_page_pos"),
        sa.CheckConstraint(
            "char_start >= 0 AND char_end >= char_start",
            name="ck_detected_entities_char_offsets",
        ),
        sa.CheckConstraint(
            "bbox_x0 >= 0.0 AND bbox_x0 <= 1.0 AND bbox_y0 >= 0.0 AND bbox_y0 <= 1.0 "
            "AND bbox_x1 >= bbox_x0 AND bbox_x1 <= 1.0 AND bbox_y1 >= bbox_y0 AND bbox_y1 <= 1.0",
            name="ck_detected_entities_bbox_normalized",
        ),
        sa.CheckConstraint(
            "char_length(masked_preview) <= 128",
            name="ck_detected_entities_masked_preview_len",
        ),
        sa.CheckConstraint(
            "value_hmac ~ '^[a-f0-9]{64}$'", name="ck_detected_entities_value_hmac_hex"
        ),
        sa.CheckConstraint(
            "recommended_action IN ('REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE')",
            name="ck_detected_entities_recommended_action",
        ),
        sa.CheckConstraint(
            "user_action_override IS NULL OR user_action_override IN "
            "('REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE')",
            name="ck_detected_entities_user_action_override",
        ),
    )
    op.create_index(
        "ix_detected_entities_org_doc_page",
        "detected_entities",
        ["organization_id", "document_id", "page_number", "id"],
    )

    op.create_table(
        "privacy_policies",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column(
            "compliance_profile",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'india_dpdp'"),
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "default_action",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'REDACT'"),
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("version >= 1", name="ck_privacy_policies_version_pos"),
        sa.CheckConstraint(
            "default_action IN ('BLOCK', 'REQUIRE_APPROVAL', 'REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'ALLOW')",
            name="ck_privacy_policies_default_action",
        ),
        sa.UniqueConstraint(
            "organization_id", "name", "version", name="uq_privacy_policies_org_name_ver"
        ),
    )
    op.create_index(
        "ix_privacy_policies_org_active",
        "privacy_policies",
        ["organization_id", "is_active"],
    )

    op.create_table(
        "policy_rules",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "policy_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("privacy_policies.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_type", sa.String(64), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False, server_default=sa.text("100")),
        sa.Column(
            "min_confidence",
            sa.Numeric(5, 4),
            nullable=False,
            server_default=sa.text("0.5000"),
        ),
        sa.Column("custom_regex", sa.String(512), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "action IN ('BLOCK', 'REQUIRE_APPROVAL', 'REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'ALLOW')",
            name="ck_policy_rules_action",
        ),
        sa.CheckConstraint(
            "min_confidence >= 0.0 AND min_confidence <= 1.0",
            name="ck_policy_rules_min_conf",
        ),
    )
    op.create_index(
        "ix_policy_rules_org_policy_prio",
        "policy_rules",
        ["organization_id", "policy_id", "priority"],
    )

    op.create_table(
        "sanitization_operations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "operation_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "source_version_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("document_versions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "output_version_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("document_versions.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "policy_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("privacy_policies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "initiated_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("idempotency_key", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("output_format", sa.String(16), nullable=False),
        sa.Column(
            "paranoid_rasterize_all_pages",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "aadhaar_mode",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'mask_last4'"),
        ),
        sa.Column("burn_labels", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "include_certificate",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("output_sha256", sa.String(64), nullable=True),
        sa.Column(
            "pages_rasterized",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "entity_counts",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "verification_report",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("certificate_sha256", sa.String(64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "output_format IN ('pdf', 'docx', 'xlsx', 'txt')",
            name="ck_sanitization_operations_output_format",
        ),
        sa.CheckConstraint(
            "aadhaar_mode IN ('mask_last4', 'redact')",
            name="ck_sanitization_operations_aadhaar_mode",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'verified', 'verification_failed', 'failed')",
            name="ck_sanitization_operations_status",
        ),
        sa.CheckConstraint(
            "output_sha256 IS NULL OR output_sha256 ~ '^[a-f0-9]{64}$'",
            name="ck_sanitization_operations_output_sha256_hex",
        ),
        sa.CheckConstraint(
            "certificate_sha256 IS NULL OR certificate_sha256 ~ '^[a-f0-9]{64}$'",
            name="ck_sanitization_operations_certificate_sha256_hex",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "operation_id",
            "status",
            name="uq_sanitization_ops_org_op_status",
        ),
    )
    op.execute(
        "CREATE INDEX ix_sanitization_operations_org_op_created "
        "ON sanitization_operations (organization_id, operation_id, created_at DESC);"
    )
    op.execute(
        "CREATE INDEX ix_sanitization_operations_org_doc_created "
        "ON sanitization_operations (organization_id, document_id, created_at DESC);"
    )

    op.create_table(
        "approval_requests",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "policy_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("privacy_policies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "requested_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "decided_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default=sa.text("'pending'")),
        sa.Column("decision_note", sa.String(512), nullable=True),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by",
            name="ck_approval_requests_four_eyes",
        ),
        sa.CheckConstraint(
            "(status = 'pending' AND decided_by IS NULL AND decided_at IS NULL) "
            "OR (status IN ('approved', 'rejected') AND decided_by IS NOT NULL AND decided_at IS NOT NULL) "
            "OR (status IN ('cancelled', 'expired'))",
            name="ck_approval_requests_decision_fields",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired')",
            name="ck_approval_requests_status",
        ),
    )
    op.execute(
        "CREATE INDEX ix_approval_requests_org_status_req "
        "ON approval_requests (organization_id, status, requested_at DESC);"
    )

    op.create_table(
        "provider_connections",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("provider_type", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column("endpoint_url", sa.String(512), nullable=True),
        sa.Column(
            "region",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'ap-south-1'"),
        ),
        sa.Column("encrypted_api_key", sa.LargeBinary(), nullable=False),
        sa.Column(
            "kms_key_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenant_kms_keys.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "provider_type IN ('openai', 'anthropic', 'gemini', 'azure_openai', 'bedrock_mumbai', 'local_vllm')",
            name="ck_provider_connections_provider_type",
        ),
    )
    op.create_index(
        "ix_provider_connections_org_type_enabled",
        "provider_connections",
        ["organization_id", "provider_type", "is_enabled"],
    )

    op.create_table(
        "api_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("key_prefix", sa.String(16), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("key_hash ~ '^[a-f0-9]{64}$'", name="ck_api_keys_key_hash_hex"),
    )
    op.execute(
        "CREATE INDEX ix_api_keys_org_revoked_created "
        "ON api_keys (organization_id, revoked_at, created_at DESC);"
    )

    # Partitioned table: gateway_requests
    op.execute(
        """
        CREATE TABLE gateway_requests (
            id UUID NOT NULL DEFAULT gen_random_uuid(),
            organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            provider_connection_id UUID NULL REFERENCES provider_connections(id) ON DELETE SET NULL,
            api_key_id UUID NULL REFERENCES api_keys(id) ON DELETE SET NULL,
            document_id UUID NULL REFERENCES documents(id) ON DELETE SET NULL,
            request_id VARCHAR(64) NOT NULL,
            model_name VARCHAR(128) NOT NULL,
            status VARCHAR(32) NOT NULL CHECK (status IN ('allowed', 'blocked', 'approval_required', 'completed', 'failed')),
            prompt_tokens INTEGER NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
            completion_tokens INTEGER NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
            entities_redacted INTEGER NOT NULL DEFAULT 0 CHECK (entities_redacted >= 0),
            entities_pseudonymized INTEGER NOT NULL DEFAULT 0 CHECK (entities_pseudonymized >= 0),
            latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (id, created_at)
        ) PARTITION BY RANGE (created_at);
        """
    )
    op.execute(
        "CREATE INDEX ix_gateway_requests_org_created "
        "ON gateway_requests (organization_id, created_at DESC);"
    )
    _create_monthly_partitions("gateway_requests", 2026, 2027)

    op.create_table(
        "pseudonym_mappings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scope_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_type", sa.String(64), nullable=False),
        sa.Column("token", sa.String(128), nullable=False),
        sa.Column("value_hmac", sa.String(64), nullable=False),
        sa.Column("encrypted_value", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("aad_context", sa.String(512), nullable=False),
        sa.Column(
            "kms_key_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenant_kms_keys.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "UPPER(entity_type) NOT IN "
            "('AADHAAR', 'AADHAAR_NUMBER', 'PASSWORD', 'CVV', 'API_KEY', 'PRIVATE_KEY')",
            name="ck_pseudonym_mappings_forbidden_entity_types",
        ),
        sa.CheckConstraint(
            "value_hmac ~ '^[a-f0-9]{64}$'", name="ck_pseudonym_mappings_value_hmac_hex"
        ),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_pseudonym_mappings_nonce_96bit"),
        sa.UniqueConstraint(
            "organization_id", "scope_id", "token", name="uq_pseudonym_org_scope_token"
        ),
    )
    op.create_index(
        "ix_pseudonym_mappings_org_scope_hmac",
        "pseudonym_mappings",
        ["organization_id", "scope_id", "value_hmac"],
    )
    op.create_index(
        "ix_pseudonym_mappings_org_expires",
        "pseudonym_mappings",
        ["organization_id", "expires_at"],
    )

    # Monthly partitioned immutable table: audit_events
    op.execute(
        """
        CREATE TABLE audit_events (
            id UUID NOT NULL DEFAULT gen_random_uuid(),
            organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            actor_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
            actor_type VARCHAR(32) NOT NULL DEFAULT 'user' CHECK (actor_type IN ('user', 'api_key', 'system', 'worker')),
            event_type VARCHAR(128) NOT NULL,
            resource_type VARCHAR(64) NOT NULL,
            resource_id VARCHAR(128) NOT NULL,
            request_id VARCHAR(64) NOT NULL,
            ip_address_hmac CHAR(64) NULL,
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
            prev_event_hash CHAR(64) NOT NULL CHECK (prev_event_hash ~ '^[a-f0-9]{64}$'),
            event_hash CHAR(64) NOT NULL CHECK (event_hash ~ '^[a-f0-9]{64}$'),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (id, created_at)
        ) PARTITION BY RANGE (created_at);
        """
    )
    op.execute(
        "CREATE INDEX ix_audit_events_org_created_id "
        "ON audit_events (organization_id, created_at DESC, id DESC);"
    )
    op.execute(
        "CREATE INDEX ix_audit_events_org_type_created "
        "ON audit_events (organization_id, event_type, created_at DESC);"
    )
    _create_monthly_partitions("audit_events", 2026, 2027)

    op.create_table(
        "organization_subscriptions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "plan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("subscription_plans.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("status", sa.String(32), nullable=False, server_default=sa.text("'active'")),
        sa.Column(
            "billing_provider",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'razorpay'"),
        ),
        sa.Column("external_subscription_id", sa.String(255), nullable=True),
        sa.Column("current_period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("current_period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "cancel_at_period_end",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "status IN ('trialing', 'active', 'past_due', 'cancelled', 'paused')",
            name="ck_organization_subscriptions_status",
        ),
        sa.CheckConstraint(
            "billing_provider IN ('razorpay', 'stripe', 'manual')",
            name="ck_organization_subscriptions_provider",
        ),
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_org_subscriptions_active_org "
        "ON organization_subscriptions (organization_id) "
        "WHERE status IN ('trialing', 'active', 'past_due');"
    )
    op.execute(
        "CREATE INDEX ix_org_subscriptions_org_period_end "
        "ON organization_subscriptions (organization_id, current_period_end DESC);"
    )

    op.create_table(
        "usage_meters",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("period_month", sa.Date(), nullable=False),
        sa.Column("docs_processed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("pages_processed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("bytes_uploaded", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "redactions_executed",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "docs_processed >= 0 AND pages_processed >= 0 AND bytes_uploaded >= 0 "
            "AND redactions_executed >= 0",
            name="ck_usage_meters_nonneg",
        ),
        sa.UniqueConstraint("organization_id", "period_month", name="uq_usage_meters_org_month"),
    )

    op.create_table(
        "billing_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "subscription_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organization_subscriptions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("provider", sa.String(32), nullable=False, server_default=sa.text("'razorpay'")),
        sa.Column("external_event_id", sa.String(255), nullable=False, unique=True),
        sa.Column("event_type", sa.String(128), nullable=False),
        sa.Column("amount_inr_paise", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("currency", sa.String(3), nullable=False, server_default=sa.text("'INR'")),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.execute(
        "CREATE INDEX ix_billing_events_org_created "
        "ON billing_events (organization_id, created_at DESC);"
    )

    # 5. ENABLE + FORCE ROW LEVEL SECURITY on organizations & all 18 tenant-scoped tables
    op.execute(enable_force_rls_sql("organizations", org_column="id"))
    for table_name in TENANT_SCOPED_TABLES:
        op.execute(enable_force_rls_sql(table_name, org_column="organization_id"))

    # 6. Append-only protections (REVOKE UPDATE/DELETE/TRUNCATE + trigger)
    for append_table in APPEND_ONLY_TABLES:
        op.execute(attach_append_only_protection_sql(append_table, runtime_role="app_runtime"))

    # 7. Least-privilege runtime grants
    op.execute(build_grant_runtime_privileges_sql(ALL_TABLES))

    # 8. Seed canonical RBAC roles, permissions (vault:restore restricted to owner), and INR plans
    op.execute(
        """
        INSERT INTO roles (name, description, is_system) VALUES
            ('owner', 'Organization owner with full billing, governance, and vault:restore rights', true),
            ('admin', 'Workspace administrator managing members, policies, and providers', true),
            ('reviewer', 'Document privacy reviewer inspecting entities and executing sanitization', true),
            ('member', 'Standard workspace member uploading documents for review', true),
            ('auditor', 'Read-only compliance auditor querying zero-PII audit logs and exports', true)
        ON CONFLICT (name) DO NOTHING;

        INSERT INTO permissions (code, description) VALUES
            ('org:read', 'Read organization metadata and compliance settings'),
            ('org:update', 'Update organization retention TTLs and compliance settings'),
            ('org:delete', 'Delete organization workspace'),
            ('members:read', 'View workspace member roster and invitations'),
            ('members:invite', 'Invite workspace members'),
            ('members:update_role', 'Modify member RBAC roles'),
            ('members:remove', 'Remove workspace members'),
            ('documents:create', 'Upload and finalize documents'),
            ('documents:read', 'List and inspect document metadata and versions'),
            ('documents:delete', 'Hard-delete documents and artifacts'),
            ('documents:sanitize', 'Trigger forensic document sanitization'),
            ('entities:read', 'Inspect masked entity candidates'),
            ('entities:override', 'Override detected entity actions'),
            ('manual_boxes:write', 'Create and remove manual redaction boxes'),
            ('policies:read', 'View privacy policies and rules'),
            ('policies:write', 'Create and publish immutable privacy policy versions'),
            ('approvals:decide', 'Approve or reject four-eyes approval requests'),
            ('audit:read', 'Query zero-PII hash-chained audit events'),
            ('audit:export', 'Export DPDP compliance audit bundles'),
            ('billing:read', 'View subscription plans and usage meters'),
            ('billing:manage', 'Manage workspace billing subscriptions'),
            ('providers:manage', 'Configure encrypted external AI provider connections'),
            ('vault:pseudonymize', 'Encrypt pseudonym mappings into tenant KMS vault'),
            ('vault:restore', 'Unseal pseudonym vault tokens back to plaintext in authorized flows (owner-only)')
        ON CONFLICT (code) DO NOTHING;

        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id
        FROM roles r
        JOIN permissions p ON (
            (r.name = 'owner')
            OR (r.name = 'admin' AND p.code NOT IN ('org:delete', 'billing:manage', 'vault:restore'))
            OR (r.name = 'reviewer' AND p.code IN (
                'org:read', 'members:read',
                'documents:create', 'documents:read', 'documents:sanitize',
                'entities:read', 'entities:override', 'manual_boxes:write',
                'policies:read', 'approvals:decide', 'audit:read', 'vault:pseudonymize'
            ))
            OR (r.name = 'member' AND p.code IN (
                'org:read', 'members:read',
                'documents:create', 'documents:read', 'documents:sanitize',
                'entities:read', 'policies:read', 'vault:pseudonymize'
            ))
            OR (r.name = 'auditor' AND p.code IN (
                'org:read', 'members:read', 'documents:read', 'entities:read',
                'policies:read', 'audit:read', 'audit:export', 'billing:read'
            ))
        )
        ON CONFLICT DO NOTHING;

        INSERT INTO subscription_plans (
            code, name, monthly_price_inr_paise, monthly_doc_limit,
            monthly_page_limit, max_seats, retention_max_hours, features
        ) VALUES
            (
                'pilot_2999',
                'Design Partner Pilot (INR 2,999/mo)',
                299900,
                500,
                5000,
                5,
                168,
                '{"india_residency": "in-blr1", "dpdp_audit_export": true, "zero_external_llm": true}'::jsonb
            ),
            (
                'starter',
                'Starter India Workspace',
                499900,
                1000,
                10000,
                10,
                168,
                '{"india_residency": "in-blr1", "dpdp_audit_export": true}'::jsonb
            ),
            (
                'growth',
                'Growth Compliance Workspace',
                1499900,
                5000,
                50000,
                25,
                720,
                '{"india_residency": "in-blr1", "dpdp_audit_export": true, "four_eyes_approvals": true}'::jsonb
            ),
            (
                'enterprise',
                'Enterprise Dedicated KMS',
                4999900,
                25000,
                250000,
                100,
                8760,
                '{"india_residency": "in-blr1", "dedicated_kms": true, "custom_retention": true}'::jsonb
            )
        ON CONFLICT (code) DO NOTHING;
        """
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE documents DROP CONSTRAINT IF EXISTS fk_documents_active_version;"
    )
    for table_name in reversed(ALL_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE;")
    op.execute("DROP FUNCTION IF EXISTS prevent_row_mutation() CASCADE;")
    op.execute("DROP FUNCTION IF EXISTS app_current_org_id() CASCADE;")
