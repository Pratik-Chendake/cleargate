# Specialist Handoff — `w1-be-core-api`

1. **Files Created / Modified**
   - `apps/api/app/main.py` — FastAPI app factory (`create_app`) with `/healthz`, `/readyz`, `/api/v1` versioning, CORS, security headers, RFC 9457 error handlers, auth/tenancy/domain router wiring, and optional dev-only localhost spike bridge.
   - `apps/api/app/core/__init__.py` — Core package marker.
   - `apps/api/app/core/config.py` — `Settings` (`PRIVACY_CORE_*`) with India-residency defaults (`blr1`), 300s pre-signed TTL cap, 50 MiB upload cap, and dev-bridge opt-in guards.
   - `apps/api/app/core/errors.py` — `AppError` hierarchy and FastAPI exception handlers returning `contracts/openapi.yaml` `ErrorEnvelope` (`DOC_REDACTION_VERIFICATION_FAILED`, `DEPENDENCY_UNAVAILABLE`, `QUOTA_EXCEEDED`, etc.) with PII-scrubbed details.
   - `apps/api/app/core/logging.py` — `structlog` JSON logging configuration + recursive `pii_scrubber_processor` scrubbing sensitive keys and Aadhaar/PAN/GSTIN/email/mobile/JWT/AWS-key patterns.
   - `apps/api/app/core/middleware.py` — `RequestContextMiddleware` propagating/generating `X-Request-ID`, binding structlog contextvars, and adding `nosniff`/`DENY`/`no-referrer`/`no-store` headers.
   - `apps/api/app/core/pagination.py` — Zero-OFFSET keyset cursor pagination (`encode_cursor`, `decode_cursor`, `paginate_keyset`, `CursorPage[T]`).
   - `apps/api/app/core/dependencies.py` — `AppContainer`, `build_container`, `get_idempotency_key`, `get_tenant_context`, and `require_permission` RBAC dependency.
   - `apps/api/app/core/dev_bridge.py` — Optional dev-only localhost spike bridge (`/api/v1/dev-bridge/storage/...`, `/api/v1/dev-bridge/jobs/...`), strictly rejected outside `local`/`dev` or non-localhost clients.
   - `apps/api/app/storage/__init__.py` — Storage package exports.
   - `apps/api/app/storage/service.py` — `StorageService`, `S3StorageBackend` (boto3 SigV4 for S3 `ap-south-1`, DO Spaces `blr1`, MinIO), `InMemoryStorageBackend`, strict `/{org_id}/...` prefix & traversal validation, 5m single-PUT/GET pre-signed URLs, SHA-256 verification, and pure-Python magic-byte checks (PDF/DOCX/XLSX/TXT/CSV/PNG/JPEG).
   - `apps/api/app/documents/__init__.py` — Documents package exports.
   - `apps/api/app/documents/schemas.py` — Pydantic v2 schemas aligned with `contracts/openapi.yaml` (`NormalizedBBox`, `EntityItem`, `EntityListResponse`, `SanitizeRequest`, etc.) and `contracts/worker_schemas.json` (`RedactionDecisionSchema`, `VerificationReportSchema`, `SanitizationCertificate`).
   - `apps/api/app/documents/jobs.py` — Procrastinate job enqueue contracts (`ProcrastinateJobDispatcher`, `InMemoryJobDispatcher`, `ExtractDetectJobPayload`, `SanitizeForensicJobPayload`, `PurgeExpiredJobPayload`).
   - `apps/api/app/documents/certificate.py` — Zero-PII `SanitizationCertificate` JSON builder (with canonical SHA-256 seal) + PDF builder (`ReportLab` primary + pure-Python PDF 1.4 fallback).
   - `apps/api/app/documents/service.py` — `DocumentService` + `InMemoryDocumentRepository` implementing idempotent uploads, finalize verification, entity review, Aadhaar `PSEUDONYMIZE` rejection, manual boxes, PolicyEngine-gated sanitization, fail-closed post-export verification gate, and physical hard delete.
   - `apps/api/app/documents/router.py` — FastAPI router for all `/documents/*` endpoints in `contracts/openapi.yaml`.
   - `apps/api/app/policies/__init__.py` — Policies package exports.
   - `apps/api/app/policies/schemas.py` — Immutable policy schemas enforcing Aadhaar `PSEUDONYMIZE` prohibition and rule regex validation.
   - `apps/api/app/policies/regex_validator.py` — ReDoS-safe `validate_safe_regex` using Python regex AST inspection (blocks nested quantifiers, quantified alternation, backreferences, lookarounds, empty matches, huge bounds) plus bounded adversarial probe.
   - `apps/api/app/policies/engine.py` — `PolicyEngine` implementing strict precedence `BLOCK > REQUIRE_APPROVAL > REDACT > MASK_LAST4 > PSEUDONYMIZE > ALLOW`.
   - `apps/api/app/policies/service.py` — `PolicyService` + `InMemoryPolicyRepository` with version auto-increment and India DPDP preset.
   - `apps/api/app/policies/router.py` — FastAPI router for `GET /policies` and `POST /policies`.
   - `apps/api/app/audit/__init__.py` — Audit package exports.
   - `apps/api/app/audit/schemas.py` — Audit event, chain verification, and DPDP export schemas.
   - `apps/api/app/audit/service.py` — Per-tenant SHA-256 hash-chained zero-PII `AuditService`, `verify_chain`, cursor-paginated queries, and DPDP compliance bundle exporter (`5m` pre-signed GET URL).
   - `apps/api/app/audit/router.py` — FastAPI router for `GET /audit/events` and `POST /audit/exports`.
   - `apps/api/app/billing/__init__.py` — Billing package exports.
   - `apps/api/app/billing/schemas.py` — Plan entitlements and monthly usage meter schemas.
   - `apps/api/app/billing/service.py` — `QuotaService`, `PLAN_CATALOG`, `ATOMIC_USAGE_UPSERT_SQL`, and thread-safe `InMemoryQuotaRepository` with idempotent atomic increment.
   - `apps/api/app/billing/router.py` — FastAPI router for `GET /billing/subscription` and `GET /billing/usage`.
   - `docs/handoffs/w1-be-core-api.md` — This specialist handoff report.

2. **Features Implemented**
   - **Core Control Plane**: `/healthz` and `/readyz` (root and `/api/v1`), `X-Request-ID` propagation, RFC 9457-inspired `ErrorEnvelope` exception handlers (combined with `@auth-rbac-eng`'s security exception handlers), `structlog` JSON logging with root PII scrubber, and keyset cursor pagination.
   - **StorageService**: 5-minute (`<=300s`) single-PUT upload and GET pre-signed URLs for S3 `ap-south-1` / DO Spaces `blr1` / MinIO, enforcing `/{org_id}/...` prefix boundaries, path traversal rejection, SHA-256 verification, and pure-Python magic-byte signature validation (zero C/C++ document parsers in `apps/api`).
   - **Documents, Review & Sanitization**: Complete `/documents/*` API surface matching `contracts/openapi.yaml`, UUID `Idempotency-Key` replay/conflict handling, Procrastinate task payload contracts (`worker.extract_and_detect`, `worker.sanitize_forensic`, `worker.purge_expired`), fail-closed `DOC_REDACTION_VERIFICATION_FAILED` handling, and `SanitizationCertificate` JSON + PDF generation.
   - **Policy Engine**: Precedence `BLOCK > REQUIRE_APPROVAL > REDACT > MASK_LAST4 > PSEUDONYMIZE > ALLOW`, four-eyes `REQUIRE_APPROVAL` gate, Aadhaar `PSEUDONYMIZE` rejection, and AST-verified ReDoS-safe custom regex validator.
   - **Audit, Billing & Dev Bridge**: Per-tenant SHA-256 hash-chained zero-PII `AuditService` + DPDP bundle export, atomic `usage_meters` `QuotaService`, and optional localhost-only Phase 0 spike bridge.

3. **Tests Executed**
   - `apps/api/.venv/Scripts/ruff.exe check apps/api/app/main.py apps/api/app/core apps/api/app/documents apps/api/app/policies apps/api/app/storage apps/api/app/audit apps/api/app/billing`
   - `$env:PYTHONPATH="apps/api"; apps/api/.venv/Scripts/mypy.exe --ignore-missing-imports apps/api/app/main.py apps/api/app/core apps/api/app/documents apps/api/app/policies apps/api/app/storage apps/api/app/audit apps/api/app/billing`
   - `apps/api/.venv/Scripts/pytest.exe -v C:\Users\prati\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py` (scratch verification suite exercising `/healthz`, `/readyz`, PII log scrubbing, keyset pagination, storage prefix & magic-byte checks, policy precedence & ReDoS rejection, end-to-end Auth+Org+MFA+Upload+Finalize+Review+Sanitize fail-closed & success+Certificate JSON/PDF+Audit chain/tamper/export+Billing+Delete, and zero-forbidden-imports check).

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   RUFF_EXIT=0
   Success: no issues found in 31 source files
   MYPY_EXIT=0
   C:\Users\prati\Downloads\cleargate\apps\api\.venv\Lib\site-packages\pytest_asyncio\plugin.py:306: PytestDeprecationWarning: The configuration option "asyncio_default_fixture_loop_scope" is unset.
   The event loop scope for asynchronous fixtures will default to the fixture scope. Future versions of pytest-asyncio will default the loop scope for asynchronous fixtures to "function" scope. Set the default fixture loop scope explicitly in order to avoid unexpected behavior in the future. Valid fixture loop scopes are: "function", "class", "module", "package", "session". Set it to "fixture-scope" to keep the current behavior.

     warnings.warn(PytestDeprecationWarning(_DEFAULT_FIXTURE_LOOP_SCOPE_UNSET))
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\apps\api\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   rootdir: C:\Users\prati
   plugins: anyio-4.16.0, asyncio-1.5.0
   asyncio: mode=Mode.STRICT, debug=False, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
   collecting ... collected 7 items

   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_healthz_readyz_and_request_id_and_rfc9457_errors PASSED [ 14%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_root_pii_scrubber_zero_raw_pii PASSED [ 28%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_keyset_pagination_and_invalid_cursor PASSED [ 42%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_storage_prefix_isolation_and_magic_bytes PASSED [ 57%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_policy_precedence_and_safe_regex_validator PASSED [ 71%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_end_to_end_api_documents_review_sanitize_audit_billing PASSED [ 85%]
   ..\..\.gemini\antigravity\brain\a31891d5-056e-40ca-9496-c255a4fa870c\scratch\test_be_core_api.py::test_certificate_pdf_builder_and_no_forbidden_imports PASSED [100%]

   ============================== warnings summary ===============================
   apps\api\.venv\Lib\site-packages\fastapi\testclient.py:1
     C:\Users\prati\Downloads\cleargate\apps\api\.venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
       from starlette.testclient import TestClient as TestClient  # noqa

   -- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
   ======================== 7 passed, 1 warning in 5.65s =========================
   PYTEST_EXIT=0
   ```

5. **Known Limitations / TODOs**
   - Domain services (`DocumentRepository`, `PolicyRepository`, `AuditRepository`, `QuotaRepository`) currently run against thread-safe in-memory implementations by default in `build_container()`. SQLAlchemy `with_tenant_tx()` repository adapters for live Postgres 16 + RLS need to be wired in Wave 2 integration (`ATOMIC_USAGE_UPSERT_SQL` is already prepared in `apps/api/app/billing/service.py`).
   - `reportlab` is in `services/worker/pyproject.toml` rather than `apps/api/pyproject.toml`, so `render_certificate_pdf` uses its pure-Python PDF 1.4 generator unless `reportlab` is installed in `apps/api/.venv` (verified producing valid `%PDF-1.4` bytes).
   - `S3StorageBackend` and `ProcrastinateJobDispatcher` were verified by typechecking/construction contracts; live MinIO/Spaces and Postgres Procrastinate integration await Docker Compose / Wave 2 wiring.

6. **Security Concerns / Audit Notes**
   - `enable_dev_spike_bridge` and `allow_dev_header_auth` both default to `False` and raise `RuntimeError` in `create_app()` if enabled outside `environment in {"local", "dev"}`; dev-bridge routes additionally verify `request.client.host` is localhost.
   - `StorageService.validate_org_prefix` rejects `..`, `\`, URL-encoded traversal, and cross-tenant keys; `apps/api` performs only pure-Python header/ZIP-entry magic-byte checks (zero C/C++ document parsers, zero `fitz`/`pymupdf`/`litellm`/`llm_guard`).
   - `AuditService` runs all metadata through `scrub_pii_value` and links each per-tenant event with SHA-256 `prev_hash`/`event_hash`; Postgres `REVOKE UPDATE/DELETE/TRUNCATE` enforces immutability at DB level (`@db-migrations`).
   - `apps/api/app/core/dependencies.py` uses `app.vault.providers.AwsKmsMumbaiProvider` when `kms_provider="aws_mumbai"`.

7. **Integration Requirements**
   - **Lead / Wave 2 DB Wiring**: Implement Postgres-backed `DocumentRepository`, `PolicyRepository`, `AuditRepository`, and `QuotaRepository` using `app.db.session.with_tenant_tx(org_id)` and wire `db_health_check` in `create_app()`.
   - **Worker (`doc-worker`)**: Consume `worker.extract_and_detect`, `worker.sanitize_forensic`, and `worker.purge_expired` Procrastinate tasks matching `apps/api/app/documents/jobs.py` payloads and report results back through the control-plane callback/DB contract.
   - **QA (`@qa-golden-tests` / `@sec-engineer`)**: Add persistent API/security test suites under `tests/api/` and `tests/security/` against `app.main.create_app`.
