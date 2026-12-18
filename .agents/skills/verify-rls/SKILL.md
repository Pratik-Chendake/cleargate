---
name: verify-rls
description: >-
  Verify PostgreSQL Row-Level Security (RLS) tenant isolation, dual-role
  permissions (app_migrator vs app_runtime NOBYPASSRLS), and fail-closed
  tenant transaction context. Use before finalizing database, auth, or API changes.
---

# Verify PostgreSQL RLS Tenant Isolation

Run this workflow to validate that every tenant-scoped table enforces strict PostgreSQL Row-Level Security without bypasses.

## Prerequisites

- Local PostgreSQL 16 is running (e.g., `docker compose up -d postgres`).
- `apps/api` (`privacy-core`) Python 3.12 environment is synced via `uv`.

## Steps

1. **Audit Migration & DB Session Invariants**
   - Inspect `apps/api/alembic/versions/` and `apps/api/app/db/` to verify:
     - Every tenant table has `organization_id UUID NOT NULL` and a leading index on `organization_id`.
     - Every tenant table runs both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
     - Runtime queries connect as `app_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`), never `app_migrator` or `postgres`.
     - `with_tenant_tx()` sets `SELECT set_config('app.current_org_id', :org_id, true)` transaction-locally (`is_local=true`), and `app_current_org_id()` fails closed when unset.
     - `pseudonym_mappings` retains its `CHECK` constraint forbidding `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, and `PRIVATE_KEY`.

2. **Apply Migrations**
   ```powershell
   cd apps\api
   uv run alembic upgrade head
   ```

3. **Run Negative RLS Isolation Tests**
   Execute the multi-threaded cross-tenant and unset-GUC negative test suite:
   ```powershell
   cd apps\api
   uv run pytest ..\..\tests\security\test_rls_isolation.py -v
   ```
   Confirm all concurrent Org A / Org B and unset `app.current_org_id` assertions pass with zero skipped security tests.

4. **Check Supporting Security Suite (Recommended)**
   ```powershell
   cd apps\api
   uv run pytest ..\..\tests\security\test_rbac_matrix.py ..\..\tests\security\test_zero_pii_logs.py -v
   ```

5. **Verify Catalog RLS State via SQL (Optional Spot Check)**
   If inspecting live Postgres directly, confirm `relrowsecurity = true` and `relforcerowsecurity = true` on all tenant tables in `pg_class`, and `rolbypassrls = false` for `app_runtime` in `pg_roles`.
