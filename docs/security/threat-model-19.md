# Threat Model (TM-01 to TM-19) & India Compliance Incident Runbook

> **Workspace Scope:** Clean-room Document Privacy & Safe-AI Workspace (`privacy-core`, `doc-worker`, `web-studio`).  
> **Trust Boundaries:**  
> - **B1 (`web-studio`):** Static React 19 SPA (`pdfjs-dist` + `jszip`, strict CSP `no-eval`, zero secrets in `VITE_*`).  
> - **B2 (`privacy-core`):** Trusted FastAPI control plane (Postgres RLS, AWS KMS Mumbai, RBAC, audit, quotas). Zero C/C++ document parsers.  
> - **B3 (`doc-worker`):** Ephemeral zero-egress sandbox (`--network=none`, `--read-only`, `--cap-drop=ALL`, RAM `tmpfs`). Zero DB, KMS, or AI API credentials.  
> - **Residency:** India-only (`blr1` DigitalOcean Bangalore + `ap-south-1` AWS Mumbai).

---

## 1. Architecture Trust Boundaries & Data Classification

```text
[Browser: web-studio (B1)]
   |  (1) Zero-upload Phase 0 Leak Inspector stays 100% in-browser
   |  (2) TLS 1.3 + JWT (15m) + HttpOnly Refresh Cookie -> /api/v1
   v
[Control Plane: privacy-core (B2)] <---> [Postgres 16 FORCE RLS] + [AWS KMS ap-south-1]
   |  (3) 5m Pre-signed S3/Spaces URL (/{org_id}/...)
   |  (4) Enqueue Procrastinate job (no raw PII in payload)
   v
[Ephemeral Sandbox: doc-worker (B3)]
   |--network=none, --read-only, --cap-drop=ALL, RAM tmpfs (/work)
   |--Input: NormalizedDocument / File bytes staged by fetcher
   |--Output: Masked previews + value_hmac + normalized bboxes + redacted artifact + VerificationReport
```

### Data Sensitivity Tiers
1. **Tier S1 (Strictly Forbidden in Persistence / Vault):** Raw Aadhaar numbers (must be `XXXX XXXX 1234` or `[REDACTED]`), passwords, CVVs, API keys, private keys.
2. **Tier S2 (Zero-Log / Transient Processing Only):** Raw source documents (24h default TTL purge), unredacted OCR text spans, DEK plaintext (RAM only during request).
3. **Tier S3 (Encrypted Tenant State):** `pseudonym_mappings` ciphertext (AES-256-GCM + AAD `org_id|scope_id|token`), KMS-wrapped DEKs.
4. **Tier S4 (Zero-PII Operational Telemetry):** `detected_entities` (masked preview + `value_hmac` + normalized `[0.0-1.0]` bbox), `audit_events` (hash-chained, zero raw PII), structured stdout JSON logs.

---

## 2. Nineteen-Point Threat Model (`TM-01` – `TM-19`)

| ID | Threat Scenario | Frameworks Mapped | Severity | Primary Mitigations & Controls | Negative Verification Test |
|---|---|---|---|---|---|
| **TM-01** | **Cross-Tenant Data Leak via Missing/Unset RLS Context (BOLA)** | OWASP Top 10:2025 A01; OWASP API 2023 API1; DPDP Rules 2025 Rule 6 | Critical | Every tenant table has `organization_id UUID NOT NULL` leading index, `ENABLE + FORCE ROW LEVEL SECURITY`, runtime role `app_runtime` with `NOBYPASSRLS`, and transaction-local `SELECT set_config('app.current_org_id', :org_id, true)`. Unset/empty GUC fails closed (`app_current_org_id()` returns NULL / raises error -> 0 rows). | `tests/security/test_rls_isolation.py` (50 concurrent threads Org A/B + unset GUC) |
| **TM-02** | **Privilege Escalation / Horizontal Role Bypass (BFLA & Vault Restore Abuse)** | OWASP Top 10:2025 A01; OWASP API 2023 API5; DPDP Rule 6(1)(c) | Critical | Strict RBAC permission matrix separating `owner`, `admin`, `reviewer`, `member`, `auditor`. `vault:restore` is isolated from standard `member`/`reviewer`/`auditor` roles; policy changes require `owner`/`admin`; four-eyes CHECK constraint on `approval_requests`. | `tests/security/test_rbac_matrix.py` |
| **TM-03** | **Refresh Token Theft & Replay / Session Fixation** | OWASP Top 10:2025 A07; OWASP API 2023 API2 | High | Argon2id password hashing; mandatory TOTP MFA (`pyotp`) for `owner`/`admin`; 15m short-lived JWT access tokens; HttpOnly/Secure/SameSite=Strict refresh cookies with token family rotation. Reuse of any previously rotated refresh token immediately revokes the entire token family + logs security event. Login brute-force limited to 5 attempts / 15m. | `tests/security/test_auth_refresh_reuse.py` |
| **TM-04** | **Superficial "Black Box Over Live Text" PDF Redaction Bypass** | OWASP Top 10:2025 A06; DPDP Sec 8(5) | Critical | Touched PDF pages MUST undergo 300-DPI bitmap raster burn-in (`pypdfium2` + `Pillow`), fresh `pikepdf.Pdf.new()` object-tree rebuild, full strip (`/Info`, XMP, `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, `/OpenAction`, `%%EOF` history), and fail-closed `PostExportVerifier` (`DOC_REDACTION_VERIFICATION_FAILED`). | Worker redaction + `PostExportVerifier` unit/integration suite |
| **TM-05** | **OOXML Hidden-Layer Leak (`w:del`, `w:rsid*`, `comments.xml`, `veryHidden` sheets)** | OWASP Top 10:2025 A06; DPDP Sec 8(5) | Critical | DOCX sanitizer (`defusedxml` + `lxml`) accepts `w:ins`, physically excises `w:del`/`w:delText`/`w:rsid*`, strips `comments.xml`, `core.xml`, `custom.xml`, headers/footers/footnotes/OLE. XLSX sanitizer drops `hidden`/`veryHidden` sheets, defined names, comments, workbook properties. `PostExportVerifier` re-opens ZIP XML to fail closed on residuals. | Worker OOXML sanitizer + verifier suite |
| **TM-06** | **Parser RCE / Memory Corruption in Trusted Control Plane** | OWASP Top 10:2025 A03, A06; OWASP API 2023 API8 | Critical | Two-boundary isolation: `privacy-core` (`apps/api`) NEVER imports C/C++ document parsers (`pikepdf`, `pypdfium2`, `pdfplumber`, `lxml`, `rapidocr`). All untrusted parsing executes inside ephemeral `doc-worker` (`--network=none`, `--read-only`, `--cap-drop=ALL`, uid=10001, gVisor `runsc`). | `tests/security/test_license_and_forbidden_imports.py` |
| **TM-07** | **ZIP Bomb, XML Entity Expansion (XXE / Billion Laughs), & Path Traversal** | OWASP Top 10:2025 A05, A10; OWASP API 2023 API4 | High | Pre-flight guard before parsing: magic-byte verification, compression ratio <= 100:1, uncompressed size <= 250 MB, entry count <= 1,000, XML nesting depth <= 64, ZIP entry path-traversal rejection, `defusedxml` blocking DTD/external entities, `PIL.Image.MAX_IMAGE_PIXELS` cap. | `tests/security/test_zip_bomb_xxe.py` |
| **TM-08** | **CSV / Spreadsheet Formula Injection (DDE / `=cmd\|` Execution)** | OWASP Top 10:2025 A05 | Medium | CSV/XLSX export pipeline prefixes dangerous leading triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP CSV Injection guidance and strips active formulas/macros where policy requires sanitization. | Worker XLSX/CSV forensic tests |
| **TM-09** | **Raw PII Leakage into Logs, `detected_entities`, or `audit_events`** | OWASP Top 10:2025 A09; DPDP Sec 8(5) & Rule 6(1)(a) | Critical | Root structlog JSON PII scrubber drops/masks PAN, Aadhaar, mobile, email, JWT, API keys; `DetectedEntityCandidate` and `EntityItem` expose only `masked_preview` + `value_hmac` + normalized bbox; `audit_events` hash-chained with zero raw PII. | `tests/security/test_zero_pii_logs.py` |
| **TM-10** | **Aadhaar Number Storage or Reversible Pseudonymization Violation** | UIDAI / Aadhaar Act 2016; DPDP Sec 8(5); Internal Invariant | Critical | Aadhaar validated via Verhoeff D5, masked strictly as `XXXX XXXX 1234` (or fully `[REDACTED]`), and **forbidden** in `pseudonym_mappings` via both application vault validation and PostgreSQL `CHECK` constraint (`AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`). | `tests/security/test_vault_crypto_aad.py` & `test_rls_isolation.py` |
| **TM-11** | **Cryptographic Cross-Scope Substitution / Nonce Reuse in Vault** | OWASP Top 10:2025 A02, A04 | High | AES-256-GCM envelope encryption via AWS KMS (`ap-south-1`), fresh CSPRNG 96-bit nonce per encryption, strict AAD binding `org_id\|scope_id\|token`. Any bit flip in ciphertext, tag, or AAD components fails closed (`InvalidTag`). | `tests/security/test_vault_crypto_aad.py` |
| **TM-12** | **Malicious Supply Chain, AGPL Copyleft Taint, or Unsafe Pickle Deserialization** | OWASP Top 10:2025 A03, A08 | Critical | Hard block on `PyMuPDF` (`fitz`, AGPL-3.0), `LiteLLM` (supply-chain/credential exfil risk), and archived `llm-guard`. Zero `.pkl`/`.pt`/`pickle.load`/`torch.load` model loading; SHA-256 pinned ONNX/safetensors loaded offline from `MODEL_DIR` inside `--network=none` worker. | `tests/security/test_license_and_forbidden_imports.py` |
| **TM-13** | **Storage Prefix Traversal & Pre-Signed URL Abuse (SSRF / Cross-Org Read)** | OWASP Top 10:2025 A01, A10; OWASP API 2023 API1, API7 | High | `document_versions.storage_object_key` enforced via DB `CHECK` and `StorageService` prefix validation (`/{org_id}/...`); single-PUT/GET pre-signed URLs expire in 5 minutes; server-side magic-byte + SHA-256 verification on `/finalize`. Zero user-supplied URLs fetched by backend or worker. | API storage & finalize negative tests |
| **TM-14** | **Ephemeral Artifact Retention Overrun / Residual Disk Leakage** | DPDP Sec 8(7) & Rule 8; CERT-In 2022 | High | `doc-worker` processes files in RAM-backed `tmpfs` wiped immediately post-job; control plane runs TTL sweeper purging expired documents (default 24h) physically from object storage and DB; `DELETE /documents/{doc_id}` executes immediate hard purge. | Worker lifecycle TTL tests & API delete tests |
| **TM-15** | **Frontend XSS / CSP Bypass / Secret Exposure in Static SPA** | OWASP Top 10:2025 A02, A05 | High | `web-studio` enforces strict CSP (`script-src 'self'`, zero `unsafe-eval`/`unsafe-inline` scripts), zero secrets in `VITE_*`, `pdfjs-dist` renders to `<canvas>` without eval, and Phase 0 Leak Inspector executes 100% locally with zero network uploads. | Frontend build/CSP checks & Vitest suite |
| **TM-16** | **Audit Trail Tampering / Non-Repudiation Failure** | OWASP Top 10:2025 A08, A09; DPDP Rule 6(1)(d); CERT-In 2022 | High | `audit_events` table is monthly partitioned, hash-chained (`prev_hash -> event_hash`), and hardened with `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_runtime`. | `tests/security/test_rls_isolation.py` (DDL verification) |
| **TM-17** | **Unbounded Resource Consumption / ReDoS / Page Flood DoS** | OWASP Top 10:2025 A10; OWASP API 2023 API4 | Medium | Upload size caps, max 100 pages per `NormalizedDocument`, `Idempotency-Key` UUID required on mutating `/uploads` and `/sanitize`, atomic `usage_meters` quota checks, and safe custom regex validation (no catastrophic backtracking) in policy engine. | API quota & custom-regex validator tests |
| **TM-18** | **LLM Prompt Injection, Sensitive Disclosure & Excessive Agency (Phase 1 & Phase 2)** | OWASP LLM Top 10:2026 LLM01–LLM10 | High | **Phase 1 MVP:** Zero external LLM APIs exist in runtime or dependencies (mitigating LLM01–LLM10 by elimination); local NER uses deterministic Tier-0 + offline INT8 ONNX (`LLM03`/`LLM04` mitigated via SHA-pinned offline weights & `--network=none`). **Phase 2 Safe-AI Gateway:** Mandatory pre-egress redaction/pseudonymization (`LLM02`), untrusted doc text quarantined from system instructions (`LLM01`), no autonomous write/delete tool execution (`LLM06`), per-tenant token caps (`LLM10`), `aadhaar` blocked from restoration (`LLM02`). | `test_license_and_forbidden_imports.py` + Phase 2 gateway policy tests |
| **TM-19** | **Cross-Border Telemetry / Model-Download Egress Violating India Residency** | DPDP Sec 16; India Residency Policy | High | Primary deployment locked to DigitalOcean Bangalore (`blr1`) + AWS Mumbai (`ap-south-1`). `doc-worker` runs `--network=none` (zero runtime HuggingFace/model downloads); `web-studio` Leak Inspector performs zero external telemetry; AWS KMS & S3 WORM audit buckets pinned to `ap-south-1`. | Infra Terraform region checks + worker `--network=none` runtime guard |

---

## 3. Framework Compliance Crosswalk

### 3.1 OWASP Top 10:2025 Coverage
- **A01 Broken Access Control:** TM-01, TM-02, TM-13 (PostgreSQL `FORCE RLS`, `NOBYPASSRLS`, RBAC matrix, `/{org_id}/` storage key prefix).
- **A02 Security Misconfiguration:** TM-11, TM-15 (Non-root `uid=10001`, `--read-only`, `--cap-drop=ALL`, strict CSP `no-eval`).
- **A03 Software Supply Chain Failures:** TM-06, TM-12 (Ban `PyMuPDF`/`LiteLLM`/`llm-guard`, SHA-pinned ONNX, `pip-audit`/gitleaks in CI).
- **A04 Cryptographic Failures:** TM-11 (AES-256-GCM, 96-bit CSPRNG nonce, AAD binding, AWS KMS Mumbai `ap-south-1`, Argon2id).
- **A05 Injection:** TM-07, TM-08, TM-15 (`defusedxml`, parameterized SQLAlchemy queries, CSV formula prefix escaping).
- **A06 Insecure Design:** TM-04, TM-05, TM-06 (Two-boundary worker isolation, 300-DPI raster burn-in + `Pdf.new()`, fail-closed `PostExportVerifier`).
- **A07 Authentication Failures:** TM-03 (15m JWT, rotated refresh cookie family + reuse revocation, mandatory admin TOTP MFA, 5/15m rate limit).
- **A08 Software & Data Integrity Failures:** TM-12, TM-16 (SHA-256 export certificate, hash-chained append-only `audit_events`, SHA-pinned weights).
- **A09 Logging & Alerting Failures:** TM-09, TM-16 (Root structlog PII scrubber, zero raw PII in DB/logs, 180-day CERT-In log retention).
- **A10 Mishandling of Exceptional Conditions (DoS/SSRF):** TM-07, TM-13, TM-17 (Fail-closed `PostExportVerifier`, zip-bomb/depth caps, zero user-URL SSRF).

### 3.2 OWASP API Security Top 10:2023 Coverage
- **API1 (BOLA):** RLS + org-scoped queries + `/{org_id}/` object keys.
- **API2 (Broken Auth):** Argon2id + TOTP + rotated refresh token family reuse detection.
- **API3 (BOPLA):** Strict Pydantic v2 schemas (`contracts/openapi.yaml`); `EntityItem` never exposes raw entity text.
- **API4 (Unrestricted Resource Consumption):** 100-page limit, 250 MB uncompressed cap, 5/15m auth rate limit, atomic `usage_meters`.
- **API5 (BFLA):** Role-permission matrix separating `vault:restore`, `policy:write`, `audit:export`.
- **API6 (Sensitive Business Flows):** `Idempotency-Key` UUID enforcement, four-eyes `approval_requests` CHECK constraint.
- **API7 (SSRF):** Zero server-side URL fetch; pre-signed S3/Spaces URLs only.
- **API8 (Security Misconfiguration):** RFC 9457 error envelopes (no stack traces), CORS allow-list, TLS-only cookies.
- **API9 (Improper Inventory):** Frozen `/api/v1` contract (`contracts/openapi.yaml`).
- **API10 (Unsafe Consumption of APIs):** Zero external LLM calls in MVP; worker output strictly validated against `contracts/worker_schemas.json`.

### 3.3 OWASP Top 10 for LLM Applications 2026 Posture
- **Phase 1 MVP:** Deterministic Tier-0 validators + offline INT8/UINT8 ONNX NER inside `--network=none` sandbox. **Zero external LLM API calls** means LLM01/LLM02/LLM05/LLM06/LLM07/LLM08/LLM09 external risks are eliminated by design.
- **Phase 2 Safe-AI Gateway (Planned):** Every prompt passes through `privacy-core` policy + pseudonymization vault (excluding Aadhaar/credentials) before any provider egress, enforcing per-org token budgets (`LLM10`), read-only output sanitization (`LLM05`), and zero autonomous DB/delete agency (`LLM06`).

### 3.4 DPDP Act 2023 & DPDP Rules 2025 Alignment
- **Rule 6 (Reasonable Security Safeguards):** Encryption at rest & in transit, Aadhaar masking/redaction, RBAC + RLS, hash-chained audit logs retained >= 1 year (zero raw PII), immutable WORM audit backups (`ap-south-1`).
- **Rule 7 (Breach Intimation):** Clear, concise initial intimation to Data Protection Board of India (DPBI) & affected Data Principals without delay, followed by detailed root-cause & mitigation report within **72 hours**.
- **Rule 8 (Data Retention & Erasure):** Configurable 24h ephemeral source document TTL + immediate physical/DB hard delete via `DELETE /api/v1/documents/{doc_id}`.

---

## 4. CERT-In 2022 Directions & 6h / 72h Incident Response Runbook

### 4.1 Mandatory Baseline Controls (CERT-In Directions, 28 Apr 2022)
1. **Time Synchronization:** All nodes (`privacy-core`, `doc-worker`, Postgres, MinIO/Spaces) synchronize via NTP to NPL/NIC IST (`Asia/Kolkata`) strata; `audit_events` store UTC + IST-verifiable timestamps with < 100ms drift.
2. **Log Retention:** Security, auth, RBAC, vault, and sanitization audit logs retained inside India (`blr1`/`ap-south-1`) for **>= 180 days** (DPDP Rule 6 target: >= 365 days) in append-only hash-chained partitions + S3 Object Lock WORM archive, containing **zero raw PII**.
3. **Designated PoC:** Dedicated Security Incident Officer registered with CERT-In (`incident@cert-in.org.in` reporting channel).

### 4.2 Dual-Clock Incident Runbook (6-Hour CERT-In & 72-Hour DPDP)

| Timeline | Phase | Mandatory Actions & Owners | Artifacts / Evidence |
|---|---|---|---|
| **T+0m to T+15m** | **Detection & Triage** | On-call engineer / SIEM alert (`audit_events` anomaly, RLS/auth reuse burst, `DOC_REDACTION_VERIFICATION_FAILED` spike, or container escape alert). Assign Incident Commander (IC). Verify NTP sync across affected hosts. | Incident ticket ID, initial timeline in IST/UTC |
| **T+15m to T+1h** | **Containment** | Revoke compromised JWT signing keys / refresh token families; freeze affected `organization_id` or `api_keys`; isolate/terminate suspect `doc-worker` / `api` pods; preserve RAM/container state & S3 WORM logs without altering `audit_events`. | Revocation audit hash, isolated pod snapshot |
| **T+1h to T+4h** | **Forensic Scoping & Classification** | Determine if incident matches any of CERT-In's 20 reportable categories (e.g., unauthorized access, data leak, ransomware, supply-chain compromise) AND whether personal data breach occurred under DPDP Sec 8(6) / Rule 7. Confirm zero raw PII in logs/dumps. | Affected org count (zero PII export), IOC list |
| **T+4h to T+6h** | **CERT-In Mandatory Filing (HARD DEADLINE: 6h)** | Security Officer submits statutory incident report to **CERT-In (`incident@cert-in.org.in`)** using CERT-In Annex format: incident type, time (IST), affected systems (`blr1`/`ap-south-1`), attack vector, containment actions taken. | CERT-In acknowledgement / tracking ID |
| **T+6h to T+24h** | **Customer / Data Principal Notice** | Notify impacted Tenant Owners (Data Fiduciaries) with plain-language summary: nature of breach, categories of data affected (never raw PII), immediate steps taken, and recommended user actions (session reset, key rotation). | Tenant notification dispatch log |
| **T+24h to T+72h** | **DPDP Detailed Report (HARD DEADLINE: 72h)** | Submit updated detailed report to DPBI (and CERT-In follow-up): confirmed root cause, exact number of affected records/entities, verified cryptographic/RLS blast radius, permanent remediation deployed, and updated preventive tests. | 72h DPDP/CERT-In final report + regression test PR |
