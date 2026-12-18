"""Dual PostgreSQL role definitions: app_migrator (DDL) vs app_runtime (NOBYPASSRLS)."""

from __future__ import annotations

from app.db.rls import APPEND_ONLY_TABLES

ROLE_MIGRATOR = "app_migrator"
ROLE_RUNTIME = "app_runtime"

BOOTSTRAP_ROLES_SQL = f"""
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE_MIGRATOR}') THEN
        BEGIN
            CREATE ROLE {ROLE_MIGRATOR} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'Skipping CREATE ROLE {ROLE_MIGRATOR}: insufficient_privilege';
        END;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE_RUNTIME}') THEN
        BEGIN
            CREATE ROLE {ROLE_RUNTIME} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'Skipping CREATE ROLE {ROLE_RUNTIME}: insufficient_privilege';
        END;
    ELSE
        BEGIN
            ALTER ROLE {ROLE_RUNTIME} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
        EXCEPTION
            WHEN insufficient_privilege THEN
                RAISE NOTICE 'Skipping ALTER ROLE {ROLE_RUNTIME}: insufficient_privilege';
        END;
    END IF;
END
$$;
""".strip()


def build_grant_runtime_privileges_sql(all_tables: tuple[str, ...]) -> str:
    """Grant least-privilege runtime permissions to app_runtime (append-only tables get SELECT+INSERT only)."""
    mutable_tables = [t for t in all_tables if t not in APPEND_ONLY_TABLES]
    append_only = [t for t in all_tables if t in APPEND_ONLY_TABLES]
    statements: list[str] = [
        f"GRANT USAGE ON SCHEMA public TO {ROLE_RUNTIME};",
        f"GRANT EXECUTE ON FUNCTION app_current_org_id() TO {ROLE_RUNTIME};",
    ]
    if mutable_tables:
        joined_mutable = ", ".join(mutable_tables)
        statements.append(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {joined_mutable} TO {ROLE_RUNTIME};")
    if append_only:
        joined_append = ", ".join(append_only)
        statements.append(f"GRANT SELECT, INSERT ON TABLE {joined_append} TO {ROLE_RUNTIME};")
        statements.append(f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE {joined_append} FROM {ROLE_RUNTIME};")

    body = "\n        ".join(statements)
    return f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE_RUNTIME}') THEN
        {body}
    END IF;
END
$$;
""".strip()
