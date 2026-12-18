# Privacy Terminology (6-Primitive Boundary) & DPDP Data Processing Agreement (DPA) Outline

> **Purpose:** Prevent legal, product, and engineering ambiguity between irreversible destruction and reversible substitution, and establish the mandatory contractual baseline under **DPDP Act 2023 Section 8(2)** and **DPDP Rules 2025 Rule 6(1)(f)**.

---

## 1. Strict 6-Primitive Privacy Boundary

Every document operation, UI label, API enum (`contracts/openapi.yaml`), and customer-facing security claim MUST use one of these six strictly bounded primitives. **Never** market `PSEUDONYMIZE` as `ANONYMIZE`, and **never** refer to visual overlay boxes as `REDACT`.

| # | Primitive | Reversibility | Technical Mechanism | Permitted Entities | Legal / Compliance Effect (DPDP & UIDAI) |
|---|---|---|---|---|---|
| **1** | **`REDACT`** | **Irreversible** (Physical destruction) | **PDF:** 300-DPI bitmap raster burn-in (`pypdfium2` + `Pillow`, `#000000` fill) + fresh `pikepdf.Pdf.new()` rebuild + metadata/XMP/JS/annotation strip + fail-closed `PostExportVerifier`. **DOCX:** Reverse-offset text replacement + `w:del`/`w:rsid*`/`comments.xml` excision. **TXT:** Deterministic character wipe (`[REDACTED]`). | All PII, financial, legal, credentials, **Aadhaar** | Personal data is permanently removed from the exported artifact; original value cannot be recovered from the output file. |
| **2** | **`MASK_LAST4`** | **Irreversible** (Partial retention) | Replaces leading characters while preserving only non-sensitive trailing digits (e.g., Aadhaar strictly formatted as `XXXX XXXX 1234`, card/account `XXXX1234`) burned into 300-DPI raster / OOXML text. | **Aadhaar** (mandatory minimum mode per UIDAI), Bank Account, Card, Mobile | Reduces identifiability while retaining verification trailing digits; **Aadhaar raw digits are never stored or pseudonymized**. |
| **3** | **`PSEUDONYMIZE`** | **Reversible** (Org-scoped KMS vault) | Replaces span with deterministic/scoped token (e.g., `[PAN_1]`, `[PERSON_2]`) and stores ciphertext in `pseudonym_mappings` encrypted with AES-256-GCM (96-bit random nonce, AAD `org_id\|scope_id\|token`, AWS KMS `ap-south-1`). Requires `vault:restore` permission (excluded from `member`/`reviewer`/`auditor`). | Name, PAN, GSTIN, Email, Mobile, Address, Org/Company | **Still Personal Data under DPDP Act 2023** because re-identification is possible with the tenant's KMS-wrapped key. **HARD BLOCKED** for `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`. |
| **4** | **`ANONYMIZE`** | **Irreversible** (No re-identification key) | Permanent removal or generalization of all direct and indirect identifiers with **no** `pseudonym_mappings` entry and **no** retained source document (only permitted after source purge + irreversible redaction/aggregation where re-identification is no longer reasonably possible). | Aggregate analytics, zero-PII benchmark metrics | Falls outside DPDP personal data scope only when re-identification is irreversibly prevented across all held datasets. **Must not** be claimed while raw source exists within 24h TTL or vault tokens exist. |
| **5** | **`DELETE`** | **Irreversible** (Physical + DB purge) | `DELETE /api/v1/documents/{doc_id}` or automated 24h TTL sweeper: physical object deletion in S3/Spaces (`/{org_id}/...`), hard DB deletion of document versions/spans, RAM `tmpfs` zeroing in `doc-worker`, and DEK destruction for cryptographic erasure of scoped tokens. | Source files, expired versions, revoked tenant vaults | Fulfills DPDP Section 8(7) & Rule 8 erasure obligations; emits a zero-PII hash-chained entry in `audit_events`. |
| **6** | **`IGNORE`** | **No transformation** | Entity candidate marked as benign / false positive (e.g., 12-digit UTR bank reference, public GSTIN/company boilerplate) via policy rule or human reviewer override. | Non-PII look-alikes, public business identifiers | Original text remains intact in exported artifact; decision is recorded (zero raw PII) in `detected_entities` / `audit_events`. |

### Boundary Guardrails
- **Contract Alignment:** `contracts/openapi.yaml` (`recommended_action`, `user_action_override`) and `contracts/worker_schemas.json` (`RedactionDecision.action`) enforce `{REDACT, MASK_LAST4, PSEUDONYMIZE, IGNORE}` at document export time. `DELETE` operates at document lifecycle level (`/documents/{doc_id}` + TTL sweeper), and `ANONYMIZE` is a compliance classification attained only when no reversible vault or source artifact remains.
- **Zero Aadhaar Vault Rule:** Attempting to `PSEUDONYMIZE` an `AADHAAR` (or `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`) is rejected at three independent layers: (1) detection/policy recommendation (`MASK_LAST4` or `REDACT` only), (2) `vault` service exception, and (3) PostgreSQL `CHECK` constraint on `pseudonym_mappings`.

---

## 2. DPDP Act 2023 Section 8(2) & DPDP Rules 2025 Rule 6(1)(f) DPA Outline

Under **Section 8(2)** of the Digital Personal Data Protection Act, 2023, a **Data Fiduciary** (Customer Organization) may engage a **Data Processor** (Workspace Operator) only under a valid contract. Under **Rule 6(1)(f)** of the DPDP Rules, 2025, that contract MUST mandate reasonable security safeguards by the Processor and any sub-processors.

### Clause 1 — Roles, Purpose Limitation & Zero Secondary Training
1. **Roles:** Customer acts as **Data Fiduciary** (`organization_id` tenant owner); Workspace Operator acts solely as **Data Processor** (`privacy-core` + `doc-worker`).
2. **Documented Instructions:** Processor processes uploaded documents exclusively to execute Customer-configured detection, review, and sanitization policies (`/api/v1/policies`, `/api/v1/documents/{doc_id}/sanitize`).
3. **Zero AI Training & Zero External Egress (MVP):** Processor MUST NOT use Customer documents, extracted spans, or pseudonym vault contents to train, fine-tune, or evaluate any machine-learning or LLM model. In Phase 1 MVP, zero external LLM APIs are invoked; all inference executes offline inside `--network=none` worker containers.

### Clause 2 — India Data Residency Lock
1. **Primary Regions:** All compute, PostgreSQL storage, KMS keys, and S3-compatible object storage MUST remain exclusively within India: **DigitalOcean Bangalore (`blr1`)** and **AWS Mumbai (`ap-south-1`)**.
2. **No Cross-Border Transfer:** Zero cross-border replication, telemetry, or third-party model downloads occur in Phase 1 MVP. Any future Phase 2 external AI provider integration requires explicit opt-in configuration (`provider_connections`), Data Fiduciary approval, and prior pseudonymization.

### Clause 3 — Reasonable Security Safeguards (Rule 6(1)(a)–(e))
Processor implements and maintains:
1. **Cryptographic & Storage Controls:** TLS 1.3 in transit; AES-256-GCM envelope encryption with per-tenant AWS KMS (`ap-south-1`) DEKs, 96-bit CSPRNG nonces, and `org_id|scope_id|token` AAD binding; Argon2id passwords; mandatory TOTP MFA for `owner`/`admin`.
2. **Multi-Tenant Isolation:** PostgreSQL `ENABLE + FORCE ROW LEVEL SECURITY` on all tenant tables, `NOBYPASSRLS` runtime role (`app_runtime`), transaction-local `app.current_org_id`, and `/{org_id}/...` storage key prefix enforcement.
3. **Zero-Egress Parser Sandboxing:** Untrusted files execute only inside ephemeral `doc-worker` (`--network=none`, `--read-only`, `--cap-drop=ALL`, RAM `tmpfs`, gVisor `runsc`), isolated from DB/KMS credentials.
4. **Forensic Export Integrity:** 300-DPI raster burn-in + `pikepdf.Pdf.new()` rebuild + OOXML hidden-layer excision + fail-closed `PostExportVerifier` + SHA-256 Sanitization Certificate.
5. **Zero-PII Observability & Auditability:** Structured logs, `detected_entities`, and `audit_events` store zero raw PII (only masked previews, HMAC digests, and normalized bounding boxes). Append-only hash-chained `audit_events` retained >= 1 year inside India.

### Clause 4 — Sub-Processor Governance (Rule 6(1)(f))
1. **Authorized Sub-Processors (India-Resident Only):**
   - Infrastructure / Object Storage: DigitalOcean India (`blr1`) and/or Amazon Web Services India (`ap-south-1`, KMS & S3 WORM).
2. **Pass-Through Safeguards:** Processor binds every sub-processor via written contract imposing data-protection and security safeguards at least as strict as this DPA and Rule 6(1).
3. **Change Notice:** Processor provides >= 30 days' prior written notice before onboarding or replacing any sub-processor, enabling Data Fiduciary objection or termination.

### Clause 5 — Retention, 24h Ephemeral TTL & Erasure (Section 8(7) & Rule 8)
1. **Ephemeral Default:** Source documents and intermediate artifacts expire automatically after the tenant-configured retention TTL (default **24 hours**) via automated physical + DB purge.
2. **On-Demand Hard Purge:** `DELETE /api/v1/documents/{doc_id}` triggers immediate deletion of storage objects, DB records, and active worker temp buffers.
3. **Offboarding:** Upon contract termination, Processor purges all remaining tenant objects and destroys tenant KMS DEK grants (cryptographic erasure) within 72 hours, retaining only zero-PII statutory `audit_events` as required by Indian law.

### Clause 6 — Personal Data Breach Notification (Section 8(6), Rule 7 & CERT-In 2022)
1. **Rapid Processor-to-Fiduciary Notice:** Processor notifies Data Fiduciary's designated security contact **without undue delay and within 4 hours** of confirming a personal data breach affecting Customer data (enabling Customer and Processor to meet the **6-hour CERT-In** reporting mandate and **72-hour DPDP Board** detailed filing).
2. **Cooperation & Forensics:** Notice includes IST timestamp, affected `organization_id` / document count (zero raw PII), root-cause summary, and containment actions taken.

### Clause 7 — Verification, Certificates & Audit Rights
1. **Self-Service Evidence:** Customer may retrieve zero-PII compliance evidence at any time via `GET /api/v1/audit/events`, `POST /api/v1/audit/exports`, and per-document SHA-256 Sanitization Certificates.
2. **Annual Assurance:** Processor maintains independent security testing results (automated negative RLS/RBAC/crypto/forensic verification suite) available to Data Fiduciary under NDA.
