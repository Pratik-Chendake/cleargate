"""PostgreSQL Row-Level Security (RLS), partition, and immutability helpers."""

from __future__ import annotations

from datetime import date

TENANT_SCOPED_TABLES: tuple[str, ...] = (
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

APPEND_ONLY_TABLES: tuple[str, ...] = (
    "sanitization_operations",
    "audit_events",
)

PARTITIONED_TABLES: tuple[str, ...] = (
    "gateway_requests",
    "audit_events",
)

FORBIDDEN_PSEUDONYM_ENTITY_TYPES: tuple[str, ...] = (
    "AADHAAR",
    "AADHAAR_NUMBER",
    "PASSWORD",
    "CVV",
    "API_KEY",
    "PRIVATE_KEY",
)

APP_CURRENT_ORG_ID_FN_SQL = """
CREATE OR REPLACE FUNCTION app_current_org_id()
RETURNS UUID
LANGUAGE plpgsql
STABLE
PARALLEL SAFE
AS $$
DECLARE
    v_raw TEXT;
BEGIN
    v_raw := NULLIF(BTRIM(current_setting('app.current_org_id', true)), '');
    IF v_raw IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN v_raw::UUID;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$;
""".strip()

IMMUTABLE_ROW_TRIGGER_FN_SQL = """
CREATE OR REPLACE FUNCTION prevent_row_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Table % is append-only; % operations are forbidden', TG_TABLE_NAME, TG_OP
        USING ERRCODE = '42501';
END;
$$;
""".strip()


def enable_force_rls_sql(table_name: str, org_column: str = "organization_id") -> str:
    """Return DDL enabling and forcing fail-closed tenant RLS on a table."""
    policy_name = f"tenant_isolation_{table_name}"
    return "\n".join(
        [
            f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;",
            f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;",
            f"DROP POLICY IF EXISTS {policy_name} ON {table_name};",
            f"CREATE POLICY {policy_name} ON {table_name}",
            "    FOR ALL",
            "    TO PUBLIC",
            f"    USING ({org_column} = app_current_org_id())",
            f"    WITH CHECK ({org_column} = app_current_org_id());",
        ]
    )


def attach_append_only_protection_sql(table_name: str, runtime_role: str = "app_runtime") -> str:
    """Return DDL revoking UPDATE/DELETE/TRUNCATE and attaching an immutability trigger."""
    trigger_name = f"trg_{table_name}_append_only"
    return "\n".join(
        [
            f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE {table_name} FROM PUBLIC;",
            "DO $$ BEGIN",
            f"    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{runtime_role}') THEN",
            f"        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE {table_name} FROM {runtime_role}';",
            "    END IF;",
            "END $$;",
            f"DROP TRIGGER IF EXISTS {trigger_name} ON {table_name};",
            f"CREATE TRIGGER {trigger_name}",
            f"    BEFORE UPDATE OR DELETE ON {table_name}",
            "    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();",
        ]
    )


def monthly_partition_sql(table_name: str, year: int, month: int) -> str:
    """Return DDL creating an idempotent monthly RANGE partition on created_at."""
    start = date(year, month, 1)
    if month == 12:
        end = date(year + 1, 1, 1)
    else:
        end = date(year, month + 1, 1)
    part_name = f"{table_name}_y{year:04d}m{month:02d}"
    return (
        f"CREATE TABLE IF NOT EXISTS {part_name} "
        f"PARTITION OF {table_name} "
        f"FOR VALUES FROM ('{start.isoformat()}T00:00:00Z') "
        f"TO ('{end.isoformat()}T00:00:00Z');"
    )
