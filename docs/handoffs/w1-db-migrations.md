# Specialist Handoff — `w1-db-migrations`

1. **Files Created / Modified**
   - `apps/api/app/db/__init__.py` — Public database package exports with lazy PEP 562 `__getattr__` loading for async session helpers.
   - `apps/api/app/db/config.py` — `DatabaseSettings` (`DATABASE_URL`, `DATABASE_MIGRATOR_URL`, pool configuration) and `normalize_async_database_url()` normalizing Postgres DSNs to `postgresql+psycopg://`.
   - `apps/api/app/db/rls.py` — `APP_CURRENT_ORG_ID_FN_SQL`, `IMMUTABLE_ROW_TRIGGER_FN_SQL`, `TENANT_SCOPED_TABLES` (18 tables), `APPEND_ONLY_TABLES`, `PARTITIONED_TABLES`, `FORBIDDEN_PSEUDONYM_ENTITY_TYPES`, `enable_force_rls_sql()`, `attach_append_only_protection_sql()`, and `monthly_partition_sql()`.
   - `apps/api/app/db/roles.py` — Dual role constants (`ROLE_MIGRATOR = "app_migrator"`, `ROLE_RUNTIME = "app_runtime"`) plus idempotent `BOOTSTRAP_ROLES_SQL` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`) and `build_grant_runtime_privileges_sql()`.
   - `apps/api/app/db/session.py` — `configure_windows_event_loop()` Windows `WindowsSelectorEventLoopPolicy` guard, SQLAlchemy 2 `build_async_engine()`, `get_engine()`, `get_session_factory()`, `dispose_engine()`, `validate_org_id()`, `set_tenant_guc()`, `with_tenant_tx()` (transaction-local `SELECT set_config('app.current_org_id', :org_id, true)`), `with_system_tx()`, and `get_db_session()`.
   - `apps/api/app/db/models.py` — SQLAlchemy 2 declarative ORM models (`Base`, `TenantMixin`) covering all 24 tables with typed columns, constraints, and leading `organization_id` indexes.
   - `apps/api/alembic.ini` — Alembic configuration pointing `script_location = alembic` and default local `app_migrator` DSN.
   - `apps/api/alembic/env.py` — Async Alembic migration environment applying `configure_windows_event_loop()`, prioritizing `DATABASE_MIGRATOR_URL` over `DATABASE_URL`, and binding `Base.metadata`.
   - `apps/api/alembic/script.py.mako` — Standard Alembic revision template.
   - `apps/api/alembic/versions/001_init_schema.py` — Initial migration (`001_init_schema`) creating dual roles, `app_current_org_id()`, `prevent_row_mutation()`, all 24 tables, monthly range partitions (`2026-01`..`2027-12` + `_default`) for `gateway_requests` and `audit_events`, leading `organization_id` indexes, `ENABLE + FORCE ROW LEVEL SECURITY` on 19 tables (`organizations` + 18 tenant tables), append-only `REVOKE UPDATE, DELETE, TRUNCATE` + immutability triggers, least-privilege `app_runtime` grants, and RBAC/plan seeds.
   - `docs/handoffs/w1-db-migrations.md` — This specialist handoff report.

2. **Features Implemented**
   - **SQLAlchemy 2 Async Session & Windows Guard (`apps/api/app/db/session.py`)**:
     - `configure_windows_event_loop()` sets `asyncio.WindowsSelectorEventLoopPolicy` on `win32` for `psycopg` 3 async compatibility (applied on module import and before engine creation/migrations).
     - `validate_org_id()` rejects `None`, blank strings, invalid UUIDs, non-UUID/str types (`TypeError`), and the nil UUID (`00000000-0000-0000-0000-000000000000`).
     - `with_tenant_tx()` opens an explicit transaction and executes `SELECT set_config('app.current_org_id', :org_id, true)` so tenant context is strictly transaction-local and cleared when pooled connections return.
   - **Fail-Closed `app_current_org_id()` & Dual Roles (`apps/api/app/db/rls.py`, `apps/api/app/db/roles.py`)**:
     - `app_current_org_id()` returns `NULL` when `app.current_org_id` is unset, blank, or not a valid UUID (`WHEN invalid_text_representation THEN RETURN NULL`), causing `organization_id = app_current_org_id()` to fail closed (0 rows visible, writes rejected).
     - Separates DDL owner `app_migrator` from `app_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`).
   - **Complete 24-Table Schema (`apps/api/alembic/versions/001_init_schema.py` & `apps/api/app/db/models.py`)**:
     - Global/catalog tables (5): `users`, `roles`, `permissions`, `role_permissions`, `subscription_plans` (seeded with `owner`/`admin`/`reviewer`/`member`/`auditor`, separating `vault:restore` exclusively to `owner`, and INR plans including `pilot_2999`).
     - Tenant root (1): `organizations` (`ENABLE + FORCE ROW LEVEL SECURITY` on `id = app_current_org_id()`).
     - Tenant-scoped tables (18, all with `organization_id UUID NOT NULL`, leading `organization_id` indexes, and `ENABLE + FORCE ROW LEVEL SECURITY`): `organization_members`, `tenant_kms_keys`, `documents`, `document_versions` (CHECK enforcing tenant-prefixed `storage_object_key` and blocking `..`), `document_processing_jobs`, `detected_entities` (zero raw PII; normalized `[0.0, 1.0]` bbox, `masked_preview`, 64-hex `value_hmac`, `is_manual_box`), `privacy_policies`, `policy_rules`, `sanitization_operations` (strictly append-only via `REVOKE UPDATE, DELETE, TRUNCATE` + `prevent_row_mutation()` trigger, keyed by `(organization_id, operation_id, status)`), `approval_requests` (four-eyes `CHECK (decided_by IS NULL OR decided_by <> requested_by)` + decision field consistency CHECK), `provider_connections`, `api_keys`, `gateway_requests` (range-partitioned on `created_at`), `pseudonym_mappings` (CHECK forbidding `AADHAAR`, `AADHAAR_NUMBER`, `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`, plus 96-bit `octet_length(nonce) = 12` CHECK), `audit_events` (monthly range-partitioned on `created_at` + `REVOKE UPDATE, DELETE, TRUNCATE` + `prevent_row_mutation()` trigger), `organization_subscriptions`, `usage_meters`, `billing_events`.

3. **Tests Executed**
   - Ran `ruff check`, `mypy`, `python -m compileall`, `alembic.script.ScriptDirectory` head validation, ORM 24-table & leading `organization_id` index assertions, and Alembic offline PostgreSQL SQL generation (`upgrade()`) in `apps/api/.venv`:
     ```powershell
     $env:PYTHONPATH="apps/api"; apps\api\.venv\Scripts\ruff.exe check apps/api/app/db apps/api/alembic; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; apps\api\.venv\Scripts\mypy.exe --config-file apps/api/pyproject.toml apps/api/app/db apps/api/alembic; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; apps\api\.venv\Scripts\python.exe -m compileall -q apps/api/app/db apps/api/alembic; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; apps\api\.venv\Scripts\python.exe -c "import io, importlib.util; from alembic.config import Config; from alembic.script import ScriptDirectory; from alembic.operations import Operations; from alembic.runtime.migration import MigrationContext; from sqlalchemy.dialects import postgresql; from app.db.models import Base; from app.db.rls import TENANT_SCOPED_TABLES; cfg = Config('apps/api/alembic.ini'); cfg.set_main_option('script_location', 'apps/api/alembic'); script = ScriptDirectory.from_config(cfg); heads = script.get_heads(); assert heads == ['001_init_schema']; assert len(Base.metadata.tables) == 24; assert all('organization_id' in Base.metadata.tables[t].c and not Base.metadata.tables[t].c['organization_id'].nullable for t in TENANT_SCOPED_TABLES); spec = importlib.util.spec_from_file_location('m001', 'apps/api/alembic/versions/001_init_schema.py'); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); buf = io.StringIO(); mc = MigrationContext.configure(dialect=postgresql.dialect(), opts={'as_sql': True, 'output_buffer': buf}); mc_ctx = mc.begin_transaction(); mc_ctx.__enter__(); op_ctx = Operations.context(mc); op_ctx.__enter__(); mod.upgrade(); op_ctx.__exit__(None, None, None); mc_ctx.__exit__(None, None, None); sql_up = buf.getvalue(); assert sql_up.count('ENABLE ROW LEVEL SECURITY') == 19; assert sql_up.count('FORCE ROW LEVEL SECURITY') == 19; assert 'NOBYPASSRLS' in sql_up and 'app_current_org_id()' in sql_up; print(f'ALL CHECKS PASSED: heads={heads}, orm_tables=24, rls_forced=19, upgrade_sql_bytes={len(sql_up)}')"
     ```

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   Success: no issues found in 8 source files
   ALL CHECKS PASSED: heads=['001_init_schema'], orm_tables=24, rls_forced=19, upgrade_sql_bytes=50330
   ```
   *(Note: Earlier run of `import app.db.session` directly in `apps/api/.venv` raised `ModuleNotFoundError: No module named 'greenlet'` because `apps/api/pyproject.toml` pins `sqlalchemy>=2.0.35,<2.2.0` without `[asyncio]`. Live PostgreSQL execution of `alembic upgrade head` and `tests/security/test_rls_isolation.py` was not run here because PostgreSQL and `greenlet` are not yet active in this environment.)*

5. **Known Limitations / TODOs**
   - **Missing `greenlet` in `apps/api/pyproject.toml` / `.venv`**: `sqlalchemy.ext.asyncio` requires `greenlet` (`sqlalchemy[asyncio]>=2.0.35,<2.2.0`). Lead should add `[asyncio]` extra to `apps/api/pyproject.toml` and re-sync `apps/api/.venv` before running `alembic upgrade head` or async engine tests.
   - **Live PostgreSQL 16 execution pending**: `001_init_schema.py` was verified via Alembic's PostgreSQL dialect offline DDL compiler (`50,330` bytes) and `ScriptDirectory`, not yet against a live PostgreSQL 16 instance.
   - **Monthly Partition Rotation**: `001_init_schema.py` pre-creates monthly partitions for `2026-01` through `2027-12` plus `_default` fallback partitions for `gateway_requests` and `audit_events`. A scheduled Wave 2 maintenance job should pre-create 2028+ monthly partitions using `monthly_partition_sql()`.

6. **Security Concerns / Audit Notes**
   - `sanitization_operations` is strictly append-only (`REVOKE UPDATE, DELETE, TRUNCATE` + `BEFORE UPDATE OR DELETE` trigger), matching the milestone invariant. Status transitions (`queued` -> `running` -> `verified`/`verification_failed`) insert new immutable rows sharing `operation_id` (`UNIQUE (organization_id, operation_id, status)`).
   - `organizations` enforces `ENABLE + FORCE ROW LEVEL SECURITY` with `id = app_current_org_id()`. When `POST /orgs` creates a new workspace, the API must generate the `org_id` UUID in Python and execute `INSERT INTO organizations` inside `with_tenant_tx(org_id)` so `WITH CHECK (id = app_current_org_id())` succeeds cleanly.
   - `users` is intentionally global (non-RLS) so users can belong to multiple organizations via `organization_members`. Auth/login flows querying `organization_members` or `api_keys` across tenants without an `org_id` must establish tenant context or use an explicit approved onboarding lookup.
   - Zero forbidden packages (`fitz`, `pymupdf`, `litellm`, `llm_guard`, `.pkl`/`.pt`) appear anywhere in `app/db` or `alembic`.

7. **Integration Requirements**
   - **Lead Orchestrator**: Update `apps/api/pyproject.toml` to `"sqlalchemy[asyncio]>=2.0.35,<2.2.0"` (to install `greenlet`), start PostgreSQL 16, run `alembic upgrade head` as `app_migrator`, and execute `tests/security/test_rls_isolation.py` as `app_runtime`.
   - **`@be-core-api` & `@auth-rbac-eng`**: Import ORM models and tenant transaction context from `app.db.models` and `app.db.session.with_tenant_tx`. Notice `sanitization_operations` requires inserting new status snapshot rows per `operation_id` rather than `UPDATE`.
   - **`@sec-engineer`**: Use `app_runtime` credentials (`DATABASE_URL`) for `tests/security/test_rls_isolation.py` and `app_migrator` (`DATABASE_MIGRATOR_URL`) only for migrations.
