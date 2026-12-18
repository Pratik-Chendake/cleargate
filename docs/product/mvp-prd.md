# Product Requirements Document — Document-First Privacy & Forensic Redaction MVP

> **Status:** Wave 1 Frozen Specification (Aligned with `contracts/openapi.yaml` v1.0.0 & `contracts/worker_schemas.json`)
> **Workspace Codename:** `cleargate` (internal only; public brand decoupled pending IP India Nice Class 9 & 42 clearance)
> **Package Scopes:** `privacy-core` (`apps/api`), `doc-worker` (`services/worker`), `web-studio` (`apps/web`)
> **Data Residency:** India (`IN-BLR1` DigitalOcean Bangalore + `ap-south-1` AWS Mumbai)

---

## 1. Executive Summary & Core Thesis

Indian SMBs and mid-market knowledge teams—specifically **Recruitment Agencies**, **Metro CA / Tax Firms**, and **Boutique Legal & Corporate Secretarial Practices**—routinely share sensitive client and candidate documents (PDFs, Word contracts, Excel workbooks, WhatsApp-scanned KYC packets) with third parties, clients, auditors, and external AI tools. Existing tools fail in two fatal ways:
1. **Fake Redaction:** Drawing black rectangles over PDF text or hiding columns/sheets in Excel leaves the underlying text stream, revision history (`w:del`, `w:rsid*`), comments, or `/Info`/XMP metadata intact and trivially extractable.
2. **Data Leakage & Residency Gaps:** Uploading raw Aadhaar, PAN, GSTIN, salary, or privileged matter files to unverified cloud tools or foreign LLM endpoints violates India's **Digital Personal Data Protection (DPDP) Act, 2023 / DPDP Rules, 2025**, **UIDAI Aadhaar masking mandates**, and client confidentiality agreements.

**MVP Product Promise:** A **document-first, India-resident forensic sanitization workspace** that takes **PDF, DOCX, XLSX/CSV, TXT, and scanned images (PNG/JPEG/TIFF)** through a **zero-egress sandboxed pipeline** (`Tier-0 deterministic validators + local INT8/UINT8 ONNX NER + RapidOCR/Tesseract`), presents every finding in a **3-pane human review studio**, burns redactions forensically (300-DPI bitmap raster burn-in + fresh `pikepdf` tree rebuild; OOXML structural excision), verifies **zero residual leaks fail-closed**, issues a **SHA-256 Sanitization Certificate**, and purges source/output artifacts automatically on a **24-hour TTL** (or instant manual hard delete).

**Critical MVP Boundary:** **Zero external LLMs** (no OpenAI/Anthropic/Gemini/LiteLLM/chat proxy) in Phase 0 or Phase 1 MVP. All detection and redaction run 100% locally inside the India-resident control plane and network-isolated (`--network=none`) `doc-worker`.

---

## 2. Target Customer Segments & Jobs-to-be-Done (JTBD)

| Segment | Primary Persona | Core Documents | Primary Pain / Leak Vector | Default Compliance Profile |
| :--- | :--- | :--- | :--- | :--- |
| **1. Recruitment & Executive Search** | Founder / Senior Recruiter / Ops Lead | Multi-column CVs (PDF/DOCX), candidate KYC packets, offer/CTC sheets (XLSX) | Leaking candidate phone/email/Aadhaar/PAN/current employer/CTC on "Blind CVs"; hidden DOCX comments & tracked changes revealing recruiter margin or prior edits. | `recruitment-blind-cv` |
| **2. Metro CA & Tax Practices** | Managing Partner / Audit Manager / Article Lead | GST invoices (digital + blurred WhatsApp JPEG scans), e-Aadhaar/PAN KYC, bank statements, Tally XLSX exports | Sending unmasked 12-digit Aadhaar (violating UIDAI `XXXX XXXX 1234` norms), confusing 12-digit UTR/reference numbers with Aadhaar, or leaking hidden/veryHidden Tally worksheets & CSV formulas. | `india-dpdp-strict` |
| **3. Boutique Legal & CS Firms** | Partner / Senior Associate / Paralegal | MSAs, NDAs, litigation annexures, board minutes, diligence data-room packs (DOCX/PDF) | Opposing counsel extracting `w:del` deleted clauses, `w:rsid*` edit history, `comments.xml` internal partner notes, or `/Info`/XMP author metadata from exported "clean" PDFs/DOCXs. | `legal-privilege-clean` |

---

## 3. Release Phasing & Explicit Scope Boundaries

### Phase 0: Client-Side Hidden-Leak Inspector (Zero-Upload Wedge)
- **Purpose:** Instant trust-building diagnostic tool running **100% in the user's browser** (`pdfjs-dist` + `jszip`) with **zero bytes uploaded** to any server.
- **Capabilities:**
  - Inspects PDFs for `/Info` metadata, XMP (`xmpMM:History`), annotations/links, embedded `/JavaScript` / `/AA` / `/OpenAction`, and invisible/off-canvas text layers.
  - Inspects DOCX for `w:ins` / `w:del` tracked changes, `comments.xml`, and `core.xml` / `custom.xml` properties.
  - Inspects XLSX/CSV for `hidden` / `veryHidden` sheets, comments, defined names, and OWASP spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
  - Produces a clear client-side risk readout and 1-click transition to Phase 1 Sanitization (with synthetic Indian CV, GST invoice, and Legal NDA sample presets for instant evaluation).

### Phase 1: Document-First Forensic Sanitization MVP (In Scope)
1. **Supported Input Formats:**
   - Born-digital PDF (`.pdf`), scanned/image-heavy PDF (`.pdf`), images (`.png`, `.jpg`/`.jpeg`, `.tiff`), Word (`.docx`), Excel/Tabular (`.xlsx`, `.csv`), and plain text (`.txt`).
   - Hard MVP limits: max **100 pages** per document (`NormalizedDocument.page_count <= 100`), zip-bomb/XXE pre-flight caps (`<=100:1` compression ratio, `<=250 MB` uncompressed, `<=1,000` archive entries, `<=64` XML depth), `PIL.Image.MAX_IMAGE_PIXELS` guard with `>2K` downscaling.
2. **Supported Output Formats (`SanitizeRequest.output_format`):** `pdf`, `docx`, `xlsx`, `txt` (image inputs export as forensically sanitized `pdf`).
3. **Detection Pipeline (Zero External LLMs):**
   - **Stage A — Structural & Hidden-Layer Extraction:** Native text + layout-sorted normalized `[0.0–1.0]` bounding boxes (`pypdfium2` + `pdfplumber` for PDF; `defusedxml` + `lxml` for OOXML; `openpyxl` for XLSX), plus hidden-layer discovery (`docx_revision`, `docx_comment`, `docx_header_footer`, `xlsx_hidden_sheet`, `xlsx_comment`).
   - **Stage B — Page-Level OCR Triage:** Native vs scanned classification; RapidOCR ONNX + Tesseract 5 CPU fallback with inverse affine transform mapping back to `[0.0–1.0]` coordinates; confidence `< 0.80` flagged `requires_human_attention = true`.
   - **Stage C — Tier-0 Deterministic Validators:**
     - **Aadhaar:** 12 digits starting `[2-9]`, **Verhoeff dihedral D5 checksum**, formatted as `XXXX XXXX 1234`; strictly **forbidden in `pseudonym_mappings`**.
     - **PAN:** 10-char regex + 4th-char taxpayer entity code validation (`P/C/H/F/A/T/B/L/J/G`).
     - **GSTIN:** State code + embedded PAN + `Z` + mod-36 check digit.
     - **Financial & Telecom:** IFSC, UPI VPA, Indian mobile (`+91`/`0`/10-digit + Devanagari digit normalization), Credit Card (Luhn checksum), Email, IPv4/IPv6, API Keys / JWTs.
   - **Stage D — Local ONNX NER & Context Classifier:** Offline `MODEL_DIR` SHA-pinned INT8/UINT8 ONNX model (Chitragupta / GLiNER-PII-base; zero runtime HuggingFace network calls), document category classification, label-proximity scoring, 12-digit UTR/reference look-alike suppression, and greedy overlap resolution prioritizing checksum-validated Tier-0 hits.
4. **3-Pane Human Review Studio (`apps/web`):**
   - **Left Pane:** Page thumbnails with per-page entity count & attention badges.
   - **Center Pane:** Canvas document renderer (`PdfCanvasViewer`) with normalized `[0.0–1.0]` `BoundingBoxLayer`, color-coded risk tokens, and `ManualBoxTool` (`R` to draw manual redaction box, `Del` to remove).
   - **Right Pane:** `EntityInspector` listing detected entities with **masked previews only** (zero raw PII returned by API), confidence scores, human-attention amber indicators, per-entity action overrides (`REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, `IGNORE`), compliance profile selector, and `paranoid_rasterize_all_pages` toggle.
5. **Forensic Sanitization & Fail-Closed Post-Export Verification:**
   - **PDF:** Selective 300-DPI bitmap raster burn-in (`pypdfium2` + `Pillow`) on touched pages (+2pt padding, `#000000` blackout or `XXXX XXXX 1234` label rendering; optional `paranoid_rasterize_all_pages`), followed by fresh `pikepdf.Pdf.new()` object-tree rebuild eliminating `%%EOF` incremental update history and stripping `/Info`, XMP (`xmpMM:History`), `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, `/OpenAction`.
   - **DOCX:** `defusedxml` + `lxml` pipeline accepting `w:ins`, physically excising `w:del` / `w:delText` and `w:rsid*` revision IDs, stripping `word/comments.xml`, `docProps/core.xml`, `docProps/custom.xml`, headers/footers/footnotes/embedded OLE objects per profile, and applying reverse-offset formatting-preserving redactions.
   - **XLSX / CSV:** Inspects and drops/scrubs `hidden` / `veryHidden` sheets, defined names, comments, and workbook properties; escapes CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP.
   - **TXT:** Deterministic offset redaction/masking.
   - **Fail-Closed Verifier (`PostExportVerifier`):** Re-opens exported artifacts from scratch to check native text extraction, structural metadata/XMP/script/`%%EOF` cleanliness, OOXML XML residual grep, and fresh OCR over redacted coordinates. Any residual match raises `ForensicVerificationError` -> HTTP/job error code `DOC_REDACTION_VERIFICATION_FAILED` and blocks download.
6. **SHA-256 Sanitization Certificate & 24h TTL Purge:**
   - Generates downloadable JSON + PDF **Sanitization Certificate** (`output_sha256`, timestamp, policy version, entity-type summary counts, hidden-layer strip status, OCR recheck verification pass, zero raw PII).
   - Automatic **24-hour TTL sweeper** physically purges source blobs, sanitized outputs, and ephemeral `tmpfs` scratch directories; users can also trigger immediate hard delete (`DELETE /api/v1/documents/{doc_id}`).
7. **Multi-Tenancy, RBAC & Audit:**
   - Org workspaces with roles (`owner`, `admin`, `reviewer`, `member`, `auditor`), mandatory TOTP MFA for `owner`/`admin`, Argon2id passwords, 15m JWT + rotating `HttpOnly` refresh cookie with reuse revocation.
   - Hash-chained zero-PII `audit_events` + DPDP compliance audit bundle export (`POST /api/v1/audit/exports`).

### Explicit Non-Goals (Deferred to Wave 2 / Post-Validation)
- **External AI / LLM Gateway Proxy:** No OpenAI, Anthropic, Gemini, Bedrock, or custom LLM prompt proxying, no `LiteLLM`, and no `llm-guard`.
- **Reversible Vault Restore for End-Users in MVP:** `PSEUDONYMIZE` action is supported in schema/policy for deterministic placeholder tokens (`[PERSON_1]`, `[ORG_1]`), while cross-session reversible LLM-response re-identification UI is deferred until Wave 2 after customer validation confirms demand. (`AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY` remain permanently forbidden from `pseudonym_mappings`.)
- **Native Desktop / Word Add-in / Browser Extension:** Web SPA + REST API only in MVP.
- **Audio/Video Redaction & Batch >100-page E-Discovery:** Capped at 100 pages per document in MVP.

---

## 4. End-to-End User Flow & API Contract Mapping

| Step | User / System Action | API / Worker Contract | Key Invariants |
| :--- | :--- | :--- | :--- |
| **1. Pre-Check (Optional)** | Drop file into **Phase 0 Leak Inspector** | Client-side only (`pdfjs-dist`, `jszip`) | 0 bytes uploaded; instant hidden-layer & metadata score. |
| **2. Upload Init** | Select file & compliance profile; request upload slot | `POST /api/v1/documents/uploads` (`Idempotency-Key`) | Checks `usage_meters` quota; issues 5m single-PUT pre-signed URL scoped to `/{org_id}/...`. |
| **3. Direct Upload & Finalize** | Browser PUTs blob directly to `IN-BLR1` object storage; confirms upload | `POST /api/v1/documents/{doc_id}/finalize` | API verifies magic bytes & SHA-256; enqueues Procrastinate detection job (`202`). |
| **4. Zero-Egress Detection** | `doc-worker` runs inside gVisor `--network=none --read-only --cap-drop=ALL` | Emits `NormalizedDocument` & `DetectedEntityCandidate[]` | Zero DB/KMS/internet access; outputs `masked_preview` + `value_hmac` only; zero raw PII stored. |
| **5. 3-Pane Review** | User inspects canvas bboxes, resolves `<0.80` amber items, adds manual boxes, overrides actions | `GET /documents/{doc_id}/preview-url`, `GET /entities`, `PATCH /entities/{id}`, `POST /manual-boxes` | Cursor pagination (`limit<=100`); normalized `[0.0–1.0]` coords; manual boxes via `R` shortcut. |
| **6. Forensic Sanitization** | User clicks **Sanitize & Verify** (`aadhaar_mode`, `paranoid_rasterize_all_pages`, `burn_labels`, `include_certificate`) | `POST /api/v1/documents/{doc_id}/sanitize` (`Idempotency-Key`) | Enqueues worker redaction + `PostExportVerifier`. |
| **7. Verify & Export** | Poll until verified; download sanitized artifact + SHA-256 Certificate | `GET /api/v1/documents/{doc_id}/sanitizations/{op_id}` | Fails closed (`DOC_REDACTION_VERIFICATION_FAILED`) if any residual match/metadata/OCR leak found. |
| **8. Purge** | User deletes immediately or 24h TTL expires | `DELETE /api/v1/documents/{doc_id}` / TTL sweeper | Physical object storage delete + DB cascade + RAM `tmpfs` shred; zero-PII audit event appended. |

---

## 5. Non-Functional Requirements (Security, Privacy, Performance, Licensing)

### 5.1 Security & Privacy Hard Requirements
- **Two-Boundary Isolation:** `privacy-core` (API) holds DB, KMS, RBAC, and billing state and **never** imports C/C++ document parsers. `doc-worker` runs ephemeral `--network=none --read-only --cap-drop=ALL` with RAM `tmpfs` and **zero** DB, KMS, or external API credentials.
- **PostgreSQL Multi-Tenancy:** Every tenant table requires `organization_id UUID NOT NULL` leading index, `ENABLE + FORCE ROW LEVEL SECURITY`, `app_runtime` role (`NOBYPASSRLS`), and transaction-local `set_config('app.current_org_id', :org_id, true)` failing closed on unset tenant context.
- **Zero Raw PII Persistence:** `detected_entities`, `document_processing_jobs`, `audit_events`, and `structlog` JSON logs must **never** store or emit raw PII strings. Only `masked_preview` (e.g., `XXXX XXXX 1234`, `AB***1234F`) and keyed `value_hmac` are persisted.
- **India Data Residency:** All compute, Postgres, object storage (`blr1`), KMS (`ap-south-1`), and transactional email (`ap-south-1`) remain strictly inside India.
- **Forbidden Software & Supply Chain:** Hard CI block on `PyMuPDF` (`fitz` — AGPL-3.0), `LiteLLM`, `llm-guard`, and `.pkl`/`.pt` pickle weights. Only Apache-2.0/MIT/BSD/MPL-2.0 libraries and SHA-pinned ONNX / safetensors models are permitted.
- **CSP & Frontend Hygiene:** Static React 19 SPA with strict CSP (`no-eval`, no inline scripts) and zero secrets in `VITE_*` environment variables.

### 5.2 Performance & Capacity SLAs (Target Benchmarks)
- **Tier-0 Deterministic Detection:** `< 2 ms / page` average.
- **End-to-End Born-Digital Document (10 pages):** `<= 15 s` p95 (upload finalize -> review ready).
- **End-to-End Scanned / OCR Document (10 pages):** `<= 60 s` p95.
- **Post-Export Forensic Verification:** `<= 5 s` p95 for standard 10-page document.
- **Local Dev / Pilot Baseline Footprint:** Full Compose stack (`postgres`, `minio`, `api`, `worker`) under `3 GB RAM` (optional ClamAV profile excluded from base budget).

---

## 6. Commercial Packaging & Pilot Pricing (Hypothesis to Validate)

| Tier | Target Buyer | Monthly Price (INR) | Included Quota | Key Features |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 0 Free Wedge** | Any visitor | ₹0 (No signup) | Unlimited local browser checks | Client-side PDF/DOCX/XLSX Hidden-Leak Inspector + synthetic demo documents. |
| **Pilot / Starter** | Boutique CA, Legal, Recruitment (1–5 seats) | **₹2,999 / month** *(100% refundable during 30-day pilot)* | 250 documents / 1,500 pages per mo | Full 3-pane studio, all 3 compliance profiles, 300-DPI forensic redaction, SHA-256 certificates, 24h TTL purge. |
| **Growth Team** | Growing Agency / Mid-size CA (up to 15 seats) | ₹7,999 / month *(post-validation)* | 1,000 documents / 6,000 pages per mo | Custom regex policies, approval workflows (`REQUIRE_APPROVAL`), DPDP audit bundle export, priority OCR queue. |
| **Enterprise India** | BFSI / Staffing / Law Firm (25+ seats) | Custom (Annual) | Custom volume | Dedicated tenant KMS key (`ap-south-1`), custom retention TTLs, SSO/SAML (Wave 2), dedicated worker pool. |

---

## 7. MVP Launch Readiness & Success Metrics

1. **Forensic Accuracy Gate:**
   - Tier-0 Indian PII recall `>= 98%` on synthetic golden corpus (Aadhaar, PAN, GSTIN, IFSC, UPI, mobile).
   - Negative-control false positive rate (FPR) `< 3%` (including 12-digit UTR look-alikes and zero-PII docs).
   - **0%** tolerance for residual leak survival in `PostExportVerifier` across PDF, DOCX, XLSX, CSV, TXT.
2. **Security Gate:**
   - 100% pass on negative security suite (50-thread concurrent RLS isolation, RBAC matrix, JWT refresh reuse revocation, zip-bomb/XXE rejection, zero-PII log assertion, license/forbidden-import check).
3. **Commercial Validation Gate (see `docs/validation/90-day-validation-plan.md`):**
   - `>= 30` completed discovery interviews across Recruitment (10), Metro CA (10), and Boutique Legal (10).
   - `>= 5` signed & paid **refundable ₹2,999/month** pilot customers using real weekly document workflows within 90 days.
