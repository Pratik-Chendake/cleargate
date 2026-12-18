# Specialist Handoff — `w1-sec-engineer`

1. **Files Created / Modified**
   - `docs/security/threat-model-19.md` — 19-point threat model (`TM-01`–`TM-19`) mapped to OWASP Top 10:2025, OWASP API 2023, OWASP LLM 2026 (Phase 1 zero-LLM + Phase 2 gateway controls), India DPDP Rules 2025, and CERT-In 2022 Directions with a 6h/72h incident response runbook.
   - `docs/security/privacy-terminology-and-dpa.md` — Strict 6-primitive boundary (`REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, `ANONYMIZE`, `DELETE`, `IGNORE`) + DPDP Act 2023 Section 8(2) & DPDP Rules 2025 Rule 6(1)(f) DPA outline.
   - `tests/security/conftest.py` — Shared workspace path helpers and 100% synthetic Verhoeff-valid Indian PII fixtures.
   - `tests/security/test_rls_isolation.py` — Alembic/RLS DDL verification (`ENABLE + FORCE ROW LEVEL SECURITY`, `NOBYPASSRLS`, `app_current_org_id()`, append-only triggers, `pseudonym_mappings` Aadhaar/secret CHECKs), `validate_org_id` fail-closed checks, `StorageService` cross-org prefix rejection, and 50-thread concurrent Org A / Org B / unset-GUC isolation test.
   - `tests/security/test_rbac_matrix.py` — Negative RBAC matrix checks across `owner`, `admin`, `reviewer`, `member`, `auditor`, mandatory MFA enforcement on privileged roles, role-escalation blocks, and cross-org access denial.
   - `tests/security/test_auth_refresh_reuse.py` — Refresh token family reuse detection (`401 AUTH_REFRESH_REUSE_DETECTED`), `alg=none`/forged/expired/wrong-type JWT rejection, mandatory owner MFA enrollment scope (`403 AUTH_MFA_ENROLLMENT_REQUIRED`) + TOTP replay protection, 5/15m login rate limiter (`429 + Retry-After`), and password policy checks.
   - `tests/security/test_zip_bomb_xxe.py` — ZIP bomb (>100:1 ratio), >1,000 entry count, Zip Slip path traversal, XXE & Billion Laughs DTD/entity payloads, XML depth > 64, magic-byte spoofing, and extractor guard AST verification.
   - `tests/security/test_zero_pii_logs.py` — Root structlog JSON PII scrubber verification, stream capture test, `AuditService` metadata scrubbing + hash-chain tamper detection, and OpenAPI/worker contract zero-raw-PII field assertions.
   - `tests/security/test_vault_crypto_aad.py` — AES-256-GCM 96-bit nonce uniqueness, AAD (`org_id|scope_id|token`) tamper rejection, cross-tenant decryption failure, `ap-south-1` KMS residency pin, `vault:restore` RBAC/MFA gates, and `AADHAAR`/`PASSWORD`/`CVV`/`API_KEY`/`PRIVATE_KEY` vault blocklist.
   - `tests/security/test_license_and_forbidden_imports.py` — AST & manifest scanner enforcing zero `PyMuPDF`/`fitz`/`LiteLLM`/`llm-guard`, zero `.pkl`/`.pt`/`pickle.load` weights, two-boundary API vs worker import isolation, `web-studio` no-eval CSP, Dockerfile UID `10001` checks, and obfuscated-import negative self-tests.
   - `docs/handoffs/w1-sec-engineer.md` — This handoff and security audit report.

2. **Features Implemented**
   - Completed all Wave 1 security engineering, threat modeling, DPDP/CERT-In compliance documentation, and automated negative security test suites with zero skipped tests (`pytest.skip` is not used anywhere).
   - Completed independent security review of `apps/api/app/{auth,tenancy,db,vault,core,audit,storage}/**`, `apps/api/alembic/versions/001_init_schema.py`, and `services/worker/app/{extractors,redaction}/**` without modifying any unowned files.

3. **Tests Executed**
   - `apps\api\.venv\Scripts\python.exe -m ruff check tests/security`
   - `apps\api\.venv\Scripts\python.exe -m pytest tests/security -v`
   - `services\worker\.venv\Scripts\python.exe -m pytest tests/security/test_zip_bomb_xxe.py tests/security/test_license_and_forbidden_imports.py tests/security/test_vault_crypto_aad.py -v`

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\apps\api\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   rootdir: C:\Users\prati\Downloads\cleargate
   plugins: anyio-4.16.0, asyncio-1.5.0
   asyncio: mode=Mode.STRICT, debug=False, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
   collecting ... collected 31 items

   tests/security/test_auth_refresh_reuse.py::test_refresh_token_reuse_revokes_entire_family_via_http_and_service PASSED [  3%]
   tests/security/test_auth_refresh_reuse.py::test_jwt_alg_none_wrong_secret_expired_and_wrong_token_type_rejected PASSED [  6%]
   tests/security/test_auth_refresh_reuse.py::test_privileged_owner_requires_totp_mfa_and_blocks_totp_replay PASSED [  9%]
   tests/security/test_auth_refresh_reuse.py::test_login_rate_limiter_5_in_15m_and_weak_password_rejected PASSED [ 12%]
   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_packages_in_manifests PASSED [ 16%]
   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_imports_or_pickle_deserialization_in_source PASSED [ 19%]
   tests/security/test_license_and_forbidden_imports.py::test_two_boundary_import_isolation PASSED [ 22%]
   tests/security/test_license_and_forbidden_imports.py::test_web_studio_csp_and_no_vite_secrets PASSED [ 25%]
   tests/security/test_license_and_forbidden_imports.py::test_dockerfiles_have_no_forbidden_packages_and_non_root_user PASSED [ 29%]
   tests/security/test_license_and_forbidden_imports.py::test_ast_scanner_catches_obfuscated_forbidden_imports PASSED [ 32%]
   tests/security/test_rbac_matrix.py::test_rbac_matrix_isolates_vault_restore_and_admin_mutations PASSED [ 35%]
   tests/security/test_rbac_matrix.py::test_owner_and_admin_without_mfa_fail_closed PASSED [ 38%]
   tests/security/test_rbac_matrix.py::test_role_escalation_and_cross_org_access_denied PASSED [ 41%]
   tests/security/test_rls_isolation.py::test_alembic_schema_enforces_force_rls_nobypassrls_and_constraints PASSED [ 45%]
   tests/security/test_rls_isolation.py::test_validate_org_id_fails_closed_on_missing_blank_malformed_or_nil_uuid PASSED [ 48%]
   tests/security/test_rls_isolation.py::test_storage_service_blocks_cross_org_key_prefix_access PASSED [ 51%]
   tests/security/test_rls_isolation.py::test_50_thread_concurrent_org_a_b_and_unset_guc_rls_isolation PASSED [ 54%]
   tests/security/test_vault_crypto_aad.py::test_vault_crypto_source_invariants PASSED [ 58%]
   tests/security/test_vault_crypto_aad.py::test_vault_aad_tampering_cross_tenant_and_forbidden_entities PASSED [ 61%]
   tests/security/test_zero_pii_logs.py::test_log_scrubber_removes_all_synthetic_indian_pii_and_secrets PASSED [ 64%]
   tests/security/test_zero_pii_logs.py::test_json_logger_emits_zero_pii_to_stream PASSED [ 67%]
   tests/security/test_zero_pii_logs.py::test_audit_service_scrubs_metadata_and_detects_tampering PASSED [ 70%]
   tests/security/test_zero_pii_logs.py::test_contracts_forbid_raw_pii_fields_in_entity_responses PASSED [ 74%]
   tests/security/test_zero_pii_logs.py::test_scrub_pii_value_handles_deep_nested_tuples_and_dicts PASSED [ 77%]
   tests/security/test_zip_bomb_xxe.py::test_worker_extractor_guards_enforce_hard_limits_in_source PASSED [ 80%]
   tests/security/test_zip_bomb_xxe.py::test_zip_bomb_compression_ratio_rejected PASSED [ 83%]
   tests/security/test_zip_bomb_xxe.py::test_zip_entry_count_limit_rejected PASSED [ 87%]
   tests/security/test_zip_bomb_xxe.py::test_zip_path_traversal_rejected PASSED [ 90%]
   tests/security/test_zip_bomb_xxe.py::test_xxe_and_billion_laughs_blocked PASSED [ 93%]
   tests/security/test_zip_bomb_xxe.py::test_xml_nesting_depth_over_64_rejected PASSED [ 96%]
   tests/security/test_zip_bomb_xxe.py::test_magic_byte_spoofing_rejected PASSED [100%]
   ======================= 31 passed, 4 warnings in 15.34s =======================
   ```
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati\Downloads\cleargate
   plugins: benchmark-5.3.1
   collecting ... collected 15 items

   tests/security/test_zip_bomb_xxe.py::test_worker_extractor_guards_enforce_hard_limits_in_source PASSED [  6%]
   tests/security/test_zip_bomb_xxe.py::test_zip_bomb_compression_ratio_rejected PASSED [ 13%]
   tests/security/test_zip_bomb_xxe.py::test_zip_entry_count_limit_rejected PASSED [ 20%]
   tests/security/test_zip_bomb_xxe.py::test_zip_path_traversal_rejected PASSED [ 26%]
   tests/security/test_zip_bomb_xxe.py::test_xxe_and_billion_laughs_blocked PASSED [ 33%]
   tests/security/test_zip_bomb_xxe.py::test_xml_nesting_depth_over_64_rejected PASSED [ 40%]
   tests/security/test_zip_bomb_xxe.py::test_magic_byte_spoofing_rejected PASSED [ 46%]
   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_packages_in_manifests PASSED [ 53%]
   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_imports_or_pickle_deserialization_in_source PASSED [ 60%]
   tests/security/test_license_and_forbidden_imports.py::test_two_boundary_import_isolation PASSED [ 66%]
   tests/security/test_license_and_forbidden_imports.py::test_web_studio_csp_and_no_vite_secrets PASSED [ 73%]
   tests/security/test_license_and_forbidden_imports.py::test_dockerfiles_have_no_forbidden_packages_and_non_root_user PASSED [ 80%]
   tests/security/test_license_and_forbidden_imports.py::test_ast_scanner_catches_obfuscated_forbidden_imports PASSED [ 86%]
   tests/security/test_vault_crypto_aad.py::test_vault_crypto_source_invariants PASSED [ 93%]
   tests/security/test_vault_crypto_aad.py::test_vault_aad_tampering_cross_tenant_and_forbidden_entities PASSED [100%]

   ============================= 15 passed in 7.80s ==============================
   ```

5. **Known Limitations / TODOs**
   - `test_50_thread_concurrent_org_a_b_and_unset_guc_rls_isolation` executes against a live PostgreSQL instance when `CLEARGATE_LIVE_RLS_TEST_URL` is set, and falls back to the in-process `_RlsPolicySimulatorStore` 50-thread concurrency harness when no Postgres server is running locally. Wave 2 CI/Docker Compose integration should set `CLEARGATE_LIVE_RLS_TEST_URL` to run the 50-thread suite against `postgres:16-alpine` under `app_runtime`.
   - `test_vault_crypto_aad.py` tests `AwsKmsMumbaiProvider` region pinning and `LocalDeterministicTestKMSProvider`; live AWS KMS Mumbai (`ap-south-1`) IAM/key-policy integration remains a Wave 2 cloud staging check.

6. **Security Concerns / Audit Notes (For Lead / Founder Review)**
   - **[HIGH] RBAC Seed vs Application Matrix Drift (`vault:restore` & Permission Codes):** `apps/api/alembic/versions/001_init_schema.py` (line 1462) excludes `vault:restore` from `admin` (`(r.name = 'admin' AND p.code <> 'vault:restore')`), granting `vault:restore` solely to `owner`, whereas `apps/api/app/tenancy/rbac.py` (line 81) grants `Permission.VAULT_RESTORE` to `Role.ADMIN`. Additionally, DB seed permission codes (`org:manage`, `documents:write`, `providers:manage`) diverge from `rbac.py` (`org:update`, `documents:create`, `documents:delete`, `members:read`, `vault:pseudonymize`). Recommend aligning `rbac.py` and `001_init_schema.py` (keeping `vault:restore` owner-only or explicitly documenting Founder policy) before Wave 2.
   - **[MEDIUM] Missing `greenlet` (`sqlalchemy[asyncio]`) in `apps/api/pyproject.toml`:** Importing `apps/api/app/db/session.py` fails in `apps/api/.venv` with `ModuleNotFoundError: No module named 'greenlet'`. Update `sqlalchemy>=2.0.35,<2.2.0` to `sqlalchemy[asyncio]>=2.0.35,<2.2.0` in `apps/api/pyproject.toml` before running `alembic upgrade head` or live async DB tests.
   - **[MEDIUM] Auth Header Trust & Production Secret Guard (`apps/api/app/auth/`):** `apps/api/app/auth/router.py` (`_extract_client_ip`) reads `X-Forwarded-For` unconditionally; behind untrusted hops this allows IP-bucket rotation (account-level 5/15m lock still mitigates single-target brute force). `AuthConfig.jwt_secret` in `apps/api/app/auth/tokens.py` has a hardcoded dev secret default—control plane startup (`apps/api/app/main.py`) must fail closed if `APP_ENV=production` uses the default secret. Consider tightening `cookie_samesite` from `"lax"` to `"strict"` on `/api/v1/auth/refresh`.
   - **[LOW] Log Scrubber Pattern Ordering (`apps/api/app/core/logging.py`):** `_PII_PATTERNS` checks `PAN` before `GSTIN`, causing 15-char GSTINs (`27ABCDE1234F1Z5`) to render partially as `27[PII_SCRUBBED:PAN]1Z5` instead of `[PII_SCRUBBED:GSTIN]`, and `MOBILE_IN` does not match `0`-prefixed 11-digit Indian mobile numbers (`09876543210`).
   - **[VERIFIED PASS] Vault Crypto, OOXML/PDF Sanitization, & Two-Boundary Isolation:** Verified `apps/api/app/vault/{crypto,providers,service}.py` enforces AES-256-GCM, 96-bit CSPRNG nonces, `org_id|scope_id|token` AAD binding, `bytearray` DEK zeroing, `ap-south-1` KMS pinning, and Aadhaar/credential blocklisting; verified `services/worker/app/redaction/{pdf_forensic,docx_forensic,verifier}.py` enforces 300-DPI raster burn-in + `pikepdf.Pdf.new()` rebuild, `defusedxml` + hardened `lxml`, and fail-closed `DOC_REDACTION_VERIFICATION_FAILED` with zero forbidden imports.

7. **Integration Requirements**
   - Lead Orchestrator:
     1. Reconcile `001_init_schema.py` RBAC seed vs `apps/api/app/tenancy/rbac.py` (`vault:restore` on `admin` and permission naming).
     2. Add `sqlalchemy[asyncio]` (for `greenlet`) in `apps/api/pyproject.toml` and wire `CLEARGATE_LIVE_RLS_TEST_URL` into CI Postgres service job for `tests/security/test_rls_isolation.py`.
     3. Enforce production `JWT_SECRET` non-default check in `apps/api/app/main.py` startup.
