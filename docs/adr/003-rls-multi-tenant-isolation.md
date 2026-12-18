# ADR 003: PostgreSQL RLS Multi-Tenant Isolation

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Scope:** All multi-tenant persistence in PostgreSQL 16 (`apps/api/app/db/`, `apps/api/alembic/versions/001_init_schema.py`).

---

## Context

In a multi-tenant B2B document privacy SaaS serving competing recruitment firms, chartered accountants, and law offices, relying solely on application-layer `WHERE organization_id = :org_id` filters is fragile: a single omitted predicate, ORM join bug, or background job misconfiguration risks catastrophic cross-tenant metadata leakage. Conversely, database-per-tenant provisioning introduces severe connection pooling, migration fan-out, and operational cost overhead for hundreds of SME workspaces.

Additionally, async connection pooling (`SQLAlchemy 2` + `psycopg` 3) reuses database connections across requests from different organizations; session-scoped GUC variables (`set_config(..., false)`) would bleed tenant identity between pooled checkouts if a transaction aborts or skips cleanup.

## Decision

1. **Shared Schema with Mandatory `organization_id` + Leading Indexes:**
   - Every tenant-scoped table across the 22-table schema includes `organization_id UUID NOT NULL` with a leading index on `(organization_id, ...)` for fast tenant-scoped queries and keyset cursor pagination.
2. **Engine-Enforced Row-Level Security (`ENABLE` + `FORCE`):**
   - Every tenant table executes both:
     - `ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;`
     - `ALTER TABLE <table> FORCE ROW LEVEL SECURITY;`
   - Policies compare `organization_id = app_current_org_id()` for `SELECT`, `INSERT`, `UPDATE`, and `DELETE`.
3. **Dual-Role Privilege Separation (`app_migrator` vs `app_runtime`):**
   - `app_migrator` owns tables and runs Alembic DDL migrations.
   - `app_runtime` is provisioned with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` and executes all runtime FastAPI and Procrastinate queries—making it impossible for the application role to bypass RLS even if compromised.
4. **Fail-Closed `app_current_org_id()` Helper:**
   - Defined in PostgreSQL to parse `NULLIF(current_setting('app.current_org_id', true), '')::uuid`.
   - When `app.current_org_id` is unset or empty, `app_current_org_id()` evaluates to `NULL`, causing all equality predicates (`organization_id = NULL`) to return **zero rows** (fail-closed) and blocking writes (`WITH CHECK`).
5. **Transaction-Local Tenant Binding (`with_tenant_tx()`):**
   - All tenant queries execute inside `with_tenant_tx(org_id)`, which begins a transaction and runs:
     ```sql
     SELECT set_config('app.current_org_id', :org_id, true);
     ```
   - Setting `is_local = true` binds the GUC strictly to the current transaction; PostgreSQL automatically resets it on `COMMIT` or `ROLLBACK`, eliminating cross-request pool contamination.
6. **Table-Level Compliance Constraints:**
   - `pseudonym_mappings` enforces a `CHECK` constraint prohibiting `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, and `PRIVATE_KEY`.
   - `audit_events` is monthly partitioned with `REVOKE UPDATE, DELETE, TRUNCATE` from `app_runtime`.
   - `approval_requests` enforces four-eyes separation (`requester_id <> approver_id`).

## Consequences

### Positive
- **Defense-in-Depth:** Even if an API endpoint or SQL query omits an explicit `organization_id` filter, PostgreSQL refuses to read or mutate another tenant's rows.
- **Pool-Safe Async Concurrency:** Transaction-local `set_config(..., true)` prevents tenant bleed under 50+ concurrent mixed-organization requests (verified by `tests/security/test_rls_isolation.py`).
- **Lean Operations:** Single PostgreSQL 16 cluster supports rapid Alembic migrations and predictable `<3 GB` local Docker footprints.

### Negative / Mitigations
- **Unscoped Queries Silently Return Empty:** Background sweepers or cross-tenant admin tasks must explicitly iterate organizations or operate via controlled non-RLS system procedures; accidental queries without `with_tenant_tx()` fail closed with empty sets, which must be caught by integration and negative security tests.
- **Query Planner Overhead:** Always mitigated by indexing `organization_id` as the leading column of tenant indexes.

## Alternatives Considered

- **Application-Only ORM Filters:** Rejected; single-point-of-failure without database-layer enforcement.
- **Database-Per-Tenant or Schema-Per-Tenant:** Rejected for MVP due to connection pool explosion, Alembic migration orchestration complexity, and excessive RAM usage.
- **Session-Scoped `SET app.current_org_id` (`is_local = false`):** Rejected due to high risk of stale tenant context leaking across pooled connections on exception paths.
