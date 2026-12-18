---
trigger: glob
globs:
  - "apps/api/**"
  - "tests/security/**"
  - "tests/api/**"
description: Enforce PostgreSQL FORCE RLS multi-tenant isolation, KMS envelope encryption, RBAC boundaries, and zero-PII persistence invariants in privacy-core.
---

# Security, Multi-Tenancy & RLS Rules (`privacy-core`)

1. **Tenant Isolation & Row-Level Security (RLS)**
   - Every tenant-scoped table MUST include `organization_id UUID NOT NULL` with a leading index on `organization_id`.
   - Every tenant-scoped table MUST enable both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
   - Runtime database connections MUST authenticate as `app_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`). Only Alembic migrations may run as `app_migrator`.
   - Every tenant-scoped transaction MUST bind context via `with_tenant_tx()` executing `SELECT set_config('app.current_org_id', :org_id, true)` (transaction-local only; never session-wide).
   - `app_current_org_id()` MUST fail closed when `app.current_org_id` is unset or empty—never fall back to a default org or return cross-tenant rows.

2. **KMS Envelope Encryption & Forbidden Pseudonym Types**
   - Encrypt pseudonymized values using AES-256-GCM with a fresh 96-bit random nonce and AAD bound to `org_id|scope_id|token`.
   - NEVER store `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, or `PRIVATE_KEY` in `pseudonym_mappings` (enforced in both service code and PostgreSQL `CHECK` constraints).
   - Aadhaar numbers MUST only be masked as `XXXX XXXX 1234` or redacted.

3. **Auth, RBAC & Audit Integrity**
   - Enforce Argon2id password hashing, mandatory TOTP MFA (`pyotp`) for `owner`/`admin`, 15-minute JWT access tokens, and rotated `HttpOnly` refresh cookies with token-family reuse revocation.
   - Keep `vault:restore` permission strictly separated from standard reviewer/member roles, and preserve four-eyes `CHECK` constraints on `approval_requests`.
   - Keep `audit_events` and `sanitization_operations` append-only (`REVOKE UPDATE, DELETE, TRUNCATE`) and verify zero raw PII appears in stdout `structlog` JSON logs, `detected_entities`, `document_processing_jobs`, or `audit_events`.
   - NEVER import C/C++ document parsers inside `apps/api`.
