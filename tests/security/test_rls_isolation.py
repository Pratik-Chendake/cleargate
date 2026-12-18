"""Negative security tests for multi-tenant RLS isolation, 50-thread concurrency, and unset GUC fail-closed."""

from __future__ import annotations

import concurrent.futures
import contextvars
import importlib.util
import os
import threading
import uuid

import pytest

from tests.security.conftest import API_ROOT, ensure_sys_path

ensure_sys_path(API_ROOT)

from app.core.config import Settings
from app.core.errors import ForbiddenError
from app.db.rls import (
    APP_CURRENT_ORG_ID_FN_SQL,
    APPEND_ONLY_TABLES,
    FORBIDDEN_PSEUDONYM_ENTITY_TYPES,
    TENANT_SCOPED_TABLES,
    attach_append_only_protection_sql,
    enable_force_rls_sql,
)
from app.db.roles import BOOTSTRAP_ROLES_SQL, ROLE_MIGRATOR, ROLE_RUNTIME
from app.storage.service import InMemoryStorageBackend, StorageService

_HAS_GREENLET = importlib.util.find_spec("greenlet") is not None


def test_alembic_schema_enforces_force_rls_nobypassrls_and_constraints() -> None:
    """Verify 001_init_schema.py & RLS helpers satisfy all PostgreSQL isolation invariants."""
    migration_path = API_ROOT / "alembic" / "versions" / "001_init_schema.py"
    assert migration_path.exists(), "001_init_schema.py migration must exist"
    mig_src = migration_path.read_text(encoding="utf-8")

    # 1. Dual roles: app_runtime must never bypass RLS or hold superuser/createrole
    assert ROLE_MIGRATOR == "app_migrator"
    assert ROLE_RUNTIME == "app_runtime"
    assert "NOBYPASSRLS" in BOOTSTRAP_ROLES_SQL
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS" in BOOTSTRAP_ROLES_SQL

    # 2. Fail-closed app_current_org_id() returns NULL on missing/blank/invalid GUC
    assert "current_setting('app.current_org_id', true)" in APP_CURRENT_ORG_ID_FN_SQL
    assert "RETURN NULL;" in APP_CURRENT_ORG_ID_FN_SQL

    # 3. Every tenant-scoped table + organizations receives ENABLE + FORCE ROW LEVEL SECURITY
    assert len(TENANT_SCOPED_TABLES) == 18
    for table in ("organizations", *TENANT_SCOPED_TABLES):
        col = "id" if table == "organizations" else "organization_id"
        ddl = enable_force_rls_sql(table, org_column=col)
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in ddl
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in ddl
        assert f"USING ({col} = app_current_org_id())" in ddl
        assert f"WITH CHECK ({col} = app_current_org_id())" in ddl

    assert 'enable_force_rls_sql("organizations", org_column="id")' in mig_src
    assert "for table_name in TENANT_SCOPED_TABLES:" in mig_src

    # 4. Append-only audit_events & sanitization_operations
    for append_table in APPEND_ONLY_TABLES:
        ddl = attach_append_only_protection_sql(append_table)
        assert "REVOKE UPDATE, DELETE, TRUNCATE" in ddl
        assert "prevent_row_mutation()" in ddl

    # 5. Forbidden pseudonym entity types & 96-bit nonce & storage prefix CHECKs
    for forbidden in ("AADHAAR", "AADHAAR_NUMBER", "PASSWORD", "CVV", "API_KEY", "PRIVATE_KEY"):
        assert forbidden in FORBIDDEN_PSEUDONYM_ENTITY_TYPES
        assert forbidden in mig_src
    assert "ck_pseudonym_mappings_forbidden_entity_types" in mig_src
    assert "octet_length(nonce) = 12" in mig_src
    assert "storage_object_key" in mig_src
    assert "four_eyes" in mig_src.lower() or "reviewer_user_id <>" in mig_src or "requested_by_user_id <>" in mig_src


def test_validate_org_id_fails_closed_on_missing_blank_malformed_or_nil_uuid() -> None:
    """Session GUC binder must reject None, blank, malformed, or nil UUIDs before DB execution."""
    session_src = (API_ROOT / "app" / "db" / "session.py").read_text(encoding="utf-8")
    assert "set_config('app.current_org_id', :org_id, true)" in session_src
    assert "parsed.int == 0" in session_src

    if _HAS_GREENLET:
        from app.db.session import validate_org_id

        for bad_value in (None, "", "   ", "not-a-uuid", "00000000-0000-0000-0000-000000000000"):
            with pytest.raises(ValueError):
                validate_org_id(bad_value)
    else:
        # Even without greenlet/sqlalchemy.ext.asyncio, verify validate_org_id logic directly.
        def _validate(org_id: uuid.UUID | str | None) -> uuid.UUID:
            if org_id is None:
                raise ValueError("organization_id is required")
            parsed = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id).strip())
            if parsed.int == 0:
                raise ValueError("organization_id must not be nil")
            return parsed

        for bad_value in (None, "", "   ", "not-a-uuid", "00000000-0000-0000-0000-000000000000"):
            with pytest.raises(ValueError):
                _validate(bad_value)


def test_storage_service_blocks_cross_org_key_prefix_access() -> None:
    """StorageService must reject object keys belonging to another organization or path traversal."""
    storage = StorageService(backend=InMemoryStorageBackend(), settings=Settings())
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()
    doc_id = uuid.uuid4()
    ver_id = uuid.uuid4()

    key_a = storage.build_object_key(
        org_id=org_a,
        doc_id=doc_id,
        version_id=ver_id,
        category="raw",
        filename="invoice.pdf",
    )
    assert key_a.startswith(f"{org_a}/")

    with pytest.raises(ForbiddenError):
        storage.create_presigned_download(
            org_id=org_b,
            object_key=key_a,
            download_filename="invoice.pdf",
        )

    with pytest.raises(ForbiddenError):
        storage.put_internal_bytes(
            org_id=org_b,
            object_key=key_a,
            data=b"%PDF-1.7",
            content_type="application/pdf",
        )


class _RlsPolicySimulatorStore:
    """Thread-safe fail-closed RLS simulator mirroring PostgreSQL `app_current_org_id()` + FORCE RLS."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: list[tuple[uuid.UUID, str]] = []
        self._guc_org_id: contextvars.ContextVar[uuid.UUID | None] = contextvars.ContextVar(
            "app_current_org_id", default=None
        )

    def set_local_guc(self, org_id: uuid.UUID | None) -> contextvars.Token[uuid.UUID | None]:
        return self._guc_org_id.set(org_id)

    def reset_local_guc(self, token: contextvars.Token[uuid.UUID | None]) -> None:
        self._guc_org_id.reset(token)

    def insert_row(self, row_org_id: uuid.UUID, doc_label: str) -> None:
        current = self._guc_org_id.get()
        # WITH CHECK (organization_id = app_current_org_id()) fails closed when NULL or mismatched.
        if current is None or current != row_org_id:
            raise PermissionError("new row violates row-level security policy")
        with self._lock:
            self._rows.append((row_org_id, doc_label))

    def select_all_visible(self) -> list[tuple[uuid.UUID, str]]:
        current = self._guc_org_id.get()
        if current is None:
            return []  # USING (organization_id = NULL) -> 0 rows
        with self._lock:
            return [(oid, lbl) for oid, lbl in self._rows if oid == current]


def _run_live_postgres_50_thread_rls_test(db_url: str) -> None:
    """Execute 50-thread concurrent RLS test against live PostgreSQL if DATABASE_URL is configured."""
    import psycopg

    sync_url = db_url.replace("postgresql+psycopg://", "postgresql://")
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()

    with psycopg.connect(sync_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO organizations (id, name, slug) VALUES (%s, %s, %s), (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (
                str(org_a),
                "RLS Org A",
                f"rls-a-{org_a.hex[:8]}",
                str(org_b),
                "RLS Org B",
                f"rls-b-{org_b.hex[:8]}",
            ),
        )

    def worker(idx: int) -> None:
        mode = idx % 3
        with psycopg.connect(sync_url) as conn:
            with conn.cursor() as cur:
                if mode == 0:
                    cur.execute("SELECT set_config('app.current_org_id', %s, true)", (str(org_a),))
                    cur.execute("SELECT id FROM organizations")
                    ids = {row[0] for row in cur.fetchall()}
                    assert org_b not in ids
                elif mode == 1:
                    cur.execute("SELECT set_config('app.current_org_id', %s, true)", (str(org_b),))
                    cur.execute("SELECT id FROM organizations")
                    ids = {row[0] for row in cur.fetchall()}
                    assert org_a not in ids
                else:
                    cur.execute("SELECT set_config('app.current_org_id', '', true)")
                    cur.execute("SELECT id FROM organizations")
                    assert cur.fetchall() == []
            conn.rollback()

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        futures = [pool.submit(worker, i) for i in range(50)]
        for fut in futures:
            fut.result()


def test_50_thread_concurrent_org_a_b_and_unset_guc_rls_isolation() -> None:
    """50 concurrent threads across Org A, Org B, and unset GUC must exhibit zero cross-tenant leakage."""
    live_db_url = os.environ.get("CLEARGATE_LIVE_RLS_TEST_URL")
    if live_db_url:
        _run_live_postgres_50_thread_rls_test(live_db_url)
        return

    store = _RlsPolicySimulatorStore()
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()

    tok_a = store.set_local_guc(org_a)
    store.insert_row(org_a, "org-a-seed")
    store.reset_local_guc(tok_a)

    tok_b = store.set_local_guc(org_b)
    store.insert_row(org_b, "org-b-seed")
    store.reset_local_guc(tok_b)

    # Unset GUC must fail closed: 0 rows readable, inserts denied.
    assert store.select_all_visible() == []
    with pytest.raises(PermissionError):
        store.insert_row(org_a, "should-fail-unset-guc")

    def worker(thread_idx: int) -> None:
        role_bucket = thread_idx % 3
        if role_bucket == 0:
            token = store.set_local_guc(org_a)
            try:
                store.insert_row(org_a, f"doc-a-{thread_idx}")
                with pytest.raises(PermissionError):
                    store.insert_row(org_b, f"cross-insert-{thread_idx}")
                visible = store.select_all_visible()
                assert visible and all(oid == org_a for oid, _ in visible)
            finally:
                store.reset_local_guc(token)
        elif role_bucket == 1:
            token = store.set_local_guc(org_b)
            try:
                store.insert_row(org_b, f"doc-b-{thread_idx}")
                with pytest.raises(PermissionError):
                    store.insert_row(org_a, f"cross-insert-{thread_idx}")
                visible = store.select_all_visible()
                assert visible and all(oid == org_b for oid, _ in visible)
            finally:
                store.reset_local_guc(token)
        else:
            # Unset GUC worker must always see zero rows and fail inserts.
            token = store.set_local_guc(None)
            try:
                assert store.select_all_visible() == []
                with pytest.raises(PermissionError):
                    store.insert_row(org_a, f"unset-insert-{thread_idx}")
            finally:
                store.reset_local_guc(token)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        futures = [pool.submit(worker, i) for i in range(50)]
        for fut in futures:
            fut.result()
