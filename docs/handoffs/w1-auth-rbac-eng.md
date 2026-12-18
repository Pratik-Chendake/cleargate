# Specialist Handoff — `w1-auth-rbac-eng`

1. **Files Created / Modified**
   - `apps/api/app/auth/__init__.py` — Package exports for authentication, MFA, tokens, rate limiting, and FastAPI router/handlers.
   - `apps/api/app/auth/exceptions.py` — `AuthError` and `install_security_exception_handlers` returning RFC 9457 `ErrorEnvelope` responses and clearing HttpOnly refresh cookies on reuse detection.
   - `apps/api/app/auth/passwords.py` — Argon2id (`argon2.Type.ID`, `t=3`, `m=65536`, `p=4`) `PasswordService` with 12–128 char policy checks and timing-equalizing `dummy_verify`.
   - `apps/api/app/auth/mfa.py` — `TOTPService` (`pyotp`, 30s interval, `valid_window=1`, replay-step tracking) with `is_mfa_mandatory_for_role` (`owner`, `admin`).
   - `apps/api/app/auth/rate_limit.py` — Thread-safe sliding-window `LoginRateLimiter` enforcing 5 failed attempts per 15 minutes (`900s`) per account and `(email, ip)` plus `25/15m` per IP.
   - `apps/api/app/auth/tokens.py` — `AuthConfig` and `TokenService` issuing 15-minute JWTs (`HS256`/`HS384`/`HS512` and `RS256`/`EdDSA`, rejecting `alg="none"`), email verification JWTs, and SHA-256-hashed opaque refresh tokens.
   - `apps/api/app/auth/schemas.py` — Pydantic v2 request/response schemas for `/auth/*` endpoints.
   - `apps/api/app/auth/service.py` — `AuthRepository` protocol, `InMemoryAuthRepository`, `EmailVerificationSender`, and `AuthService` (register, verify-email, login, mandatory owner/admin MFA gate, refresh token family rotation with whole-family reuse revocation, logout, MFA enroll/verify).
   - `apps/api/app/auth/router.py` — FastAPI `APIRouter` for `POST /auth/register`, `POST /auth/verify-email`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `POST /auth/mfa/enroll`, `POST /auth/mfa/verify`, plus `build_principal_resolver`.
   - `apps/api/app/tenancy/__init__.py` — Package exports for RBAC, tenant context, RLS GUC helper, schemas, service, and router.
   - `apps/api/app/tenancy/rbac.py` — 5-role RBAC permission matrix (`owner`, `admin`, `reviewer`, `member`, `auditor`) strictly separating `vault:restore` from `vault:pseudonymize` and `documents:*`, plus `can_assign_role`.
   - `apps/api/app/tenancy/context.py` — `TenancyError`, `TenantContext`, and fail-closed `bind_tenant_guc_sync` / `bind_tenant_guc_async` (`SELECT set_config('app.current_org_id', :org_id, true)`).
   - `apps/api/app/tenancy/schemas.py` — Pydantic v2 schemas for organizations, masked member listings, and invitations.
   - `apps/api/app/tenancy/service.py` — `TenancyRepository` protocol, `InMemoryTenancyRepository`, `InvitationMailer`, `mask_email_address`, and `TenancyService`.
   - `apps/api/app/tenancy/router.py` — FastAPI `APIRouter` for `POST /orgs`, `GET /orgs/current`, `PATCH /orgs/current`, `GET /orgs/members`, `POST /orgs/invitations`, `POST /orgs/invitations/accept`.
   - `apps/api/app/vault/__init__.py` — Package exports for KMS envelope encryption, providers, exceptions, and vault service.
   - `apps/api/app/vault/exceptions.py` — `VaultError`, `VaultForbiddenEntityError`, `VaultCryptoError`, `KmsProviderError`, `VaultPermissionError`.
   - `apps/api/app/vault/providers.py` — `KMSProvider` protocol, `AwsKmsMumbaiProvider` (pinned to `ap-south-1` via `boto3`), and `LocalDeterministicTestKMSProvider` (HKDF-SHA256 + AES-256-GCM key wrapping with context verification).
   - `apps/api/app/vault/crypto.py` — `EnvelopeCipher` (AES-256-GCM, 96-bit random `os.urandom(12)` nonce, canonical `AAD = f"{org_id}|{scope_id}|{token}"`, delimiter-injection guard, `bytearray` DEK zeroing) and `BLOCKED_ENTITY_TYPES` (`AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`).
   - `apps/api/app/vault/service.py` — `VaultRepository`, `InMemoryVaultRepository`, `VaultActor`, and `VaultService` enforcing `vault:pseudonymize` vs `vault:restore`, tenant isolation, and verified MFA for `owner`/`admin`.
   - `docs/handoffs/w1-auth-rbac-eng.md` — This specialist handoff report.

2. **Features Implemented**
   - **Authentication & Session Security (`app/auth`)**:
     - Argon2id password hashing with 12–128 char validation and constant-time dummy verification on unknown emails.
     - Mandatory TOTP MFA (`pyotp`, replay-step protection) for `owner` and `admin`: un-enrolled privileged logins receive a restricted `mfa_enroll` scope token blocked from `/orgs/*` until `/auth/mfa/enroll` + `/auth/mfa/verify` complete; enrolled logins require `totp_code`.
     - 15-minute access JWTs (`HS256`/`HS384`/`HS512`/`RS256`/`EdDSA`; `alg="none"` rejected) + HttpOnly `SameSite=lax` refresh cookies bound to `RefreshFamilyRecord` rotation; replaying a rotated or revoked refresh token immediately revokes the entire token family (`AUTH_REFRESH_REUSE_DETECTED`, HTTP 401) and clears the cookie.
     - Thread-safe sliding-window `LoginRateLimiter` enforcing 5 failed attempts per 15 minutes (`429 AUTH_RATE_LIMITED` + `Retry-After`).
   - **Tenancy & RBAC (`app/tenancy`)**:
     - 5-role permission matrix (`owner`, `admin`, `reviewer`, `member`, `auditor`) where `vault:restore` is granted exclusively to `owner`/`admin` (requiring verified MFA) and withheld from `reviewer`, `member`, and `auditor`.
     - Organization creation/retrieval/settings updates (`raw_retention_hours`, `sanitized_retention_hours`, `audit_retention_days`, compliance defaults), masked member listing (zero raw PII), and SHA-256-hashed single-use invitations with anti-escalation checks (`admin` cannot invite `owner`).
     - Fail-closed `bind_tenant_guc_sync` / `bind_tenant_guc_async` validating UUIDs before executing `SELECT set_config('app.current_org_id', :org_id, true)`.
   - **KMS Envelope Vault (`app/vault`)**:
     - AES-256-GCM per-record DEK encryption with 96-bit random nonces, `AAD = org_id|scope_id|token`, KMS `EncryptionContext`, and DEK memory zeroing in `finally`.
     - Hard-block rejecting `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, and `PRIVATE_KEY` before DEK generation or persistence.
     - `AwsKmsMumbaiProvider` (`ap-south-1` residency check) and `LocalDeterministicTestKMSProvider` for offline deterministic testing.

3. **Tests Executed**
   - Lint & static typecheck (via scratch `.venv` containing `ruff` and `mypy`):
     - `ruff check apps/api/app/auth apps/api/app/tenancy apps/api/app/vault`
     - `mypy --config-file apps/api/pyproject.toml apps/api/app/auth apps/api/app/tenancy apps/api/app/vault`
   - Unit & security tests (via `apps/api/.venv/Scripts/python.exe` after final edit):
     - `apps\api\.venv\Scripts\python.exe -m pytest -v -c apps\api\pyproject.toml C:\Users\prati\.gemini\antigravity\brain\de11d6a0-34cc-49ef-949e-8dc03b3928f7\scratch\test_auth_tenancy_vault.py tests\security\test_vault_crypto_aad.py`

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   Success: no issues found in 20 source files
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\apps\api\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   rootdir: C:\Users\prati\Downloads\cleargate
   configfile: pyproject.toml
   plugins: anyio-4.16.0, asyncio-1.5.0
   asyncio: mode=Mode.STRICT, debug=False, asyncio_default_fixture_loop_scope=None, asyncio_default_test_loop_scope=function
   collecting ... collected 8 items

   apps\api::test_argon2id_password_policy_and_verification PASSED          [ 12%]
   apps\api::test_jwt_15m_ttl_and_rs256_eddsa_algorithms PASSED             [ 25%]
   apps\api::test_full_auth_mfa_refresh_rotation_and_reuse_revocation PASSED [ 37%]
   apps\api::test_login_rate_limiter_5_per_15m PASSED                       [ 50%]
   apps\api::test_rbac_matrix_and_invitations_and_rls_guc PASSED            [ 62%]
   apps\api::test_vault_aws_kms_mumbai_adapter_and_local_deterministic_provider PASSED [ 75%]
   apps\api::test_vault_crypto_source_invariants PASSED                     [ 87%]
   apps\api::test_vault_aad_tampering_cross_tenant_and_forbidden_entities PASSED [100%]

   ============================== warnings summary ===============================
   apps\api\.venv\Lib\site-packages\fastapi\testclient.py:1
     C:\Users\prati\Downloads\cleargate\apps\api\.venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
       from starlette.testclient import TestClient as TestClient  # noqa

   -- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
   ======================== 8 passed, 1 warning in 5.08s =========================
   ```

5. **Known Limitations / TODOs**
   - Default repositories (`InMemoryAuthRepository`, `InMemoryTenancyRepository`, `InMemoryVaultRepository`) are in-memory implementations behind `AuthRepository`, `TenancyRepository`, and `VaultRepository` protocols; PostgreSQL SQLAlchemy repository implementations binding to `apps/api/app/db/models.py` and `bind_tenant_guc_async` should be wired in Wave 2 integration (while keeping `AuthService`/`TenancyService`/`VaultService` signatures unchanged).
   - `LoginRateLimiter` is process-local in-memory; multi-replica production deployments should swap in a Redis-backed rate-limiter backend with identical `check` / `record_failure` / `reset` semantics.
   - Email delivery uses `EmailVerificationSender` and `InvitationMailer` protocols (`InMemory*` outboxes for tests); AWS SES `ap-south-1` adapters should be attached in production wiring.

6. **Security Concerns / Audit Notes**
   - `AuthConfig.cookie_secure` defaults to `True`; local plain-HTTP dev servers must explicitly configure `cookie_secure=False` only in `local`/`dev` environments, never in `staging`/`production`.
   - `AuthConfig.jwt_secret` has a dev placeholder default for local test ergonomics; production startup in `app/main.py` MUST validate non-default KMS/JWT secrets (or enforce `RS256`/`EdDSA` private/public keys from secrets manager).
   - `LocalDeterministicTestKMSProvider` is strictly for local/CI tests and must be rejected when `environment == "production"`.
   - Zero raw PII, passwords, TOTP secrets, raw refresh tokens, or decrypted vault plaintexts are logged (`structlog` logs only UUIDs, event names, and non-PII enums).

7. **Integration Requirements**
   - `@be-core-api` (`apps/api/app/main.py`): Mount `create_auth_router(auth_service)` and `create_tenancy_router(tenancy_service, build_principal_resolver(auth_service))` under `/api/v1`, and call `install_security_exception_handlers(app, ...)` (or map `AuthError`, `TenancyError`, and `VaultError` in `app/core/errors.py`).
   - `@be-core-api`: Pass `audit_hook` into `AuthService` and `VaultService` to persist `auth.refresh_reuse_detected`, `vault.pseudonym_stored`, and `vault.pseudonym_restored` events to `AuditService`.
   - `@sec-engineer`: `tests/security/test_rbac_matrix.py` and `tests/security/test_auth_refresh_reuse.py` can directly exercise `app.auth`, `app.tenancy`, and `app.vault` routers and services.
