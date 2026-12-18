# System Architecture — Document Privacy & Safe-AI Workspace

> **Internal Workspace Codename:** `cleargate` (decoupled from public brand titles pending IP India Nice Class 9 & 42 clearance; package scopes: `privacy-core`, `doc-worker`, `web-studio`).
> **Scope:** Standalone clean-room India-resident architecture (`blr1` DigitalOcean Bangalore + `ap-south-1` AWS Mumbai). Zero external LLMs in the Document-First MVP.

---

## 1. Architectural Principles & Trust Boundaries

The system enforces a strict **Two-Boundary Modular Monolith + Zero-Egress Worker** design alongside a static browser SPA:

1. **Client Edge (`apps/web`, `web-studio`):** Static React 19 + Vite + Tailwind v4 workstation with strict `no-eval` CSP and zero secrets in `VITE_*`. Includes a 100% browser-only Hidden-Leak Inspector (`pdfjs-dist` + `jszip`) that inspects files locally before any upload occurs.
2. **Boundary 1 — Trusted Control Plane (`apps/api`, `privacy-core`):** FastAPI modular monolith handling identity, RBAC, PostgreSQL Row-Level Security (RLS), KMS envelope cryptography, pre-signed object storage URLs, policies, audit logs, billing meters, and Procrastinate job orchestration. **Hard rule:** `apps/api` NEVER imports C/C++ document parsers (`pikepdf`, `pypdfium2`, `lxml`, etc.) and NEVER persists raw PII in logs, `detected_entities`, `document_processing_jobs`, or `audit_events`.
3. **Boundary 2 — Zero-Egress Document Sandbox (`services/worker`, `doc-worker`):** Ephemeral parser, OCR, PII detection, forensic redaction, and fail-closed verification worker running under gVisor (`runsc`) with `--network=none`, `--read-only`, `--cap-drop=ALL`, and RAM-backed `tmpfs`. **Hard rule:** `services/worker` holds ZERO database, KMS, object storage, or external AI credentials and NEVER imports `PyMuPDF` (`fitz`), `LiteLLM`, or `llm-guard`.

### System Topology Diagram

```mermaid
flowchart TB
    subgraph ClientEdge["Client Browser Edge (apps/web - web-studio)"]
        C1["1. SPA Shell & Design System"]
        C2["2. Browser Leak Inspector (pdfjs-dist + jszip)"]
        C3["3. 3-Pane Review & Preview Studio"]
    end

    subgraph CloudInfra["India-Resident Substrate (DO blr1 + AWS ap-south-1)"]
        PG["PostgreSQL 16 (ENABLE + FORCE RLS)"]
        OBJ["S3-Compatible Object Store (DO Spaces blr1 / MinIO)"]
        KMS["AWS KMS Mumbai (ap-south-1)"]
    end

    subgraph ControlPlane["Boundary 1: Trusted Control Plane (apps/api - privacy-core)"]
        API["4. FastAPI Gateway & RFC 9457 Envelope"]
        AUTH["5. Auth & Refresh Family Engine"]
        RBAC["6. Tenancy & RBAC Matrix"]
        VAULT["7. KMS Envelope & Pseudonym Vault"]
        DB["8. SQLAlchemy 2 Async + RLS Tx Wrapper"]
        STOR["9. Pre-Signed Storage Broker"]
        POL["10. Policy Precedence Engine"]
        ORCH["11. Document Orchestrator & Procrastinate"]
        AUD["12. Zero-PII Audit Ledger & Quota Meter"]
    end

    subgraph HostBridge["Host Sandbox Bridge"]
        FETCH["13. Host Fetcher & gVisor runsc Runner"]
    end

    subgraph WorkerSandbox["Boundary 2: Zero-Egress Sandbox (services/worker - doc-worker)"]
        EXT["14. Pre-Flight & Format Extractors"]
        OCR["15. Image Guard & CPU OCR"]
        T0["16. Tier-0 Deterministic Indian Validators"]
        ML["17. Offline ONNX NER & Context Classifier"]
        PDFR["18. Forensic PDF & TXT Sanitizer"]
        OOXMLR["19. Forensic OOXML & CSV Sanitizer"]
        VER["20. Fail-Closed Post-Export Verifier & Lifecycle"]
    end

    C1 -->|"HTTPS /api/v1"| API
    C2 -.->|"100% Local Zero-Upload"| C1
    C3 -->|"5m Pre-Signed PUT/GET"| OBJ
    API --> AUTH --> RBAC --> DB
    API --> POL
    API --> ORCH
    API --> VAULT --> KMS
    API --> STOR --> OBJ
    API --> AUD --> DB
    DB --> PG
    ORCH -->|"Procrastinate Job"| FETCH
    FETCH -->|"Stage RAM tmpfs (--network=none)"| EXT
    EXT --> OCR --> T0 --> ML
    ORCH -->|"RedactionDecisions JSON"| FETCH
    FETCH --> PDFR
    FETCH --> OOXMLR
    PDFR --> VER
    OOXMLR --> VER
    VER -->|"Verified Artifact + Report"| FETCH
    FETCH -->|"Upload Clean Output"| OBJ
```

---

## 2. Twenty-Component Inventory

| # | Component | Package / Path | Boundary | Primary Responsibility |
|---|---|---|---|---|
| 1 | **SPA Shell & Design System** | `apps/web/src/App.tsx`, `src/components/` | Client Edge | React 19 + Tailwind v4 workstation UI, strict `no-eval` CSP, `IN-BLR1` region badge, quota bar, data tables |
| 2 | **Browser Hidden-Leak Inspector** | `apps/web/src/features/leak-inspector/` | Client Edge | Zero-upload local scan (`pdfjs-dist` + `jszip`) for PDF `/Info`/XMP/JS/invisible text, DOCX revisions/comments, XLSX hidden sheets, CSV formulas |
| 3 | **3-Pane Review & Preview Studio** | `apps/web/src/features/review/`, `features/preview/` | Client Edge | Page thumbnails, normalized `[0.0–1.0]` bounding-box canvas, manual box shortcuts (`R`/`Del`), entity decision inspector, diff & SHA-256 certificate |
| 4 | **FastAPI Gateway & Middleware** | `apps/api/app/main.py`, `app/core/` | Boundary 1 | `/api/v1` routing, `/healthz`, `/readyz`, `X-Request-ID`, `Idempotency-Key`, RFC 9457 `ErrorEnvelope`, `structlog` JSON PII scrubber |
| 5 | **Auth & Session Family Engine** | `apps/api/app/auth/` | Boundary 1 | Argon2id hashing, mandatory `pyotp` TOTP MFA for `owner`/`admin`, 15m JWT access tokens, rotated `HttpOnly` refresh cookies with reuse revocation, 5/15m rate limiter |
| 6 | **Multi-Tenancy & RBAC Guard** | `apps/api/app/tenancy/` | Boundary 1 | Workspace lifecycle, member invitations, RBAC matrix (`owner`, `admin`, `reviewer`, `member`, `auditor`), separation of `vault:restore` |
| 7 | **KMS Envelope & Pseudonym Vault** | `apps/api/app/vault/` | Boundary 1 | AES-256-GCM (96-bit nonce, AAD `org_id\|scope_id\|token`) via AWS KMS Mumbai (`ap-south-1`) or deterministic test KMS; blocks `AADHAAR`/`PASSWORD`/`CVV`/`API_KEY`/`PRIVATE_KEY` |
| 8 | **PostgreSQL RLS Persistence Layer** | `apps/api/app/db/`, `apps/api/alembic/` | Boundary 1 | SQLAlchemy 2 async + `psycopg`, `app_migrator` vs `app_runtime` (`NOBYPASSRLS`), `with_tenant_tx()` transaction-local `set_config`, 22 RLS-enforced tables |
| 9 | **Pre-Signed Storage Broker** | `apps/api/app/storage/` | Boundary 1 | `boto3` S3-compatible 5m single-PUT/GET URLs enforcing `/{org_id}/...` key prefix and post-upload magic-byte + SHA-256 validation |
| 10 | **Policy Precedence Engine** | `apps/api/app/policies/` | Boundary 1 | Versioned rules evaluated as `BLOCK > REQUIRE_APPROVAL > REDACT > MASK_LAST4 > PSEUDONYMIZE > ALLOW`, four-eyes approvals, safe custom regex validator |
| 11 | **Document Orchestrator & Queue** | `apps/api/app/documents/` | Boundary 1 | Upload/finalize/entity-review/sanitize endpoints, Procrastinate (`procrastinate[psycopg]`) worker dispatch, JSON/PDF `SanitizationCertificate` builder |
| 12 | **Audit Ledger & Quota Meter** | `apps/api/app/audit/`, `app/billing/` | Boundary 1 | Monthly partitioned hash-chained `audit_events` (`REVOKE UPDATE/DELETE/TRUNCATE`), DPDP bundle exports, atomic `usage_meters` |
| 13 | **Host Fetcher & gVisor Runner** | `services/worker/fetcher.py`, `sandbox_runner.py` | Bridge | Fetches blob by storage key on host, mounts RAM `tmpfs`, executes `doc-worker` in `runsc` (`--network=none --read-only --cap-drop=ALL`), writes verified artifact back |
| 14 | **Pre-Flight & Format Extractors** | `services/worker/app/extractors/`, `app/schemas/` | Boundary 2 | Zip-bomb/XML-depth guard (`<=100:1`, `<=250 MB`, `<=1,000` entries, `<=64` XML depth), `pypdfium2`+`pdfplumber` PDF extractor, `defusedxml`+`lxml` OOXML extractor, TXT extractor |
| 15 | **Image Guard & CPU OCR Engine** | `services/worker/app/ocr/` | Boundary 2 | Native-vs-scanned page triage, `MAX_IMAGE_PIXELS` cap, `>2K` downscale, deskew with inverse affine mapping to `[0.0–1.0]`, RapidOCR ONNX + Tesseract 5 adapter |
| 16 | **Tier-0 Indian PII Validators** | `services/worker/app/detection/` | Boundary 2 | Verhoeff D5 Aadhaar (`XXXX XXXX 1234`), PAN (4th-char code), GSTIN (mod-36), IFSC, UPI VPA, Indian mobile (+Devanagari digits), Luhn cards, email/IP/secrets |
| 17 | **Offline ONNX NER & Classifier** | `services/worker/app/detection/`, `app/classifier/`, `app/perf/` | Boundary 2 | Warm ONNX Runtime pool (`MODEL_DIR` SHA-pinned INT8/UINT8 Chitragupta/GLiNER-PII-base), label proximity, 12-digit UTR look-alike suppression, HMAC + masked preview |
| 18 | **Forensic PDF & TXT Sanitizer** | `services/worker/app/redaction/pdf_forensic.py`, `txt_redactor.py` | Boundary 2 | Selective 300-DPI raster burn-in (`pypdfium2`+`Pillow`), `pikepdf.Pdf.new()` tree rebuild eliminating `%%EOF` history and `/Info`/XMP/`/Annots`/`/JavaScript`/actions; TXT masker |
| 19 | **Forensic OOXML & CSV Sanitizer** | `services/worker/app/redaction/docx_forensic.py`, `xlsx_csv_forensic.py` | Boundary 2 | `defusedxml`+`lxml` DOCX revision/comment/OLE strip + reverse-offset redaction; `openpyxl`+`defusedxml` XLSX hidden/veryHidden sheet/comment scrub + OWASP CSV formula escaping |
| 20 | **Fail-Closed Verifier & Lifecycle** | `services/worker/app/redaction/verifier.py`, `app/lifecycle/` | Boundary 2 | Re-opens exported output from scratch (native text, `pikepdf` structure, OOXML XML grep, fresh OCR over redacted boxes); raises `DOC_REDACTION_VERIFICATION_FAILED` on any leak; `tmpfs` cleanup + 24h TTL purge contract |

---

## 3. Core Pipelines & Data Flows

### 3.1 End-to-End Document Pipeline

All document exchanges strictly obey `contracts/openapi.yaml` and `contracts/worker_schemas.json`. Raw PII never leaves the browser/object-storage/ephemeral-`tmpfs` execution path into PostgreSQL or logs.

```mermaid
sequenceDiagram
    autonumber
    participant Browser as "Browser SPA (web-studio)"
    participant API as "Control Plane (privacy-core)"
    participant Store as "Object Storage (blr1 / MinIO)"
    participant Queue as "Procrastinate (PostgreSQL)"
    participant Host as "Host Fetcher & runsc"
    participant Worker as "Zero-Egress Worker (doc-worker)"

    Browser->>Browser: "Optional local Hidden-Leak Inspector"
    Browser->>API: "POST /api/v1/documents/uploads (Idempotency-Key)"
    API->>API: "Check quota + issue /{org_id}/... key"
    API-->>Browser: "201 Created + 5m pre-signed PUT URL"
    Browser->>Store: "PUT raw document directly to Object Storage"
    Browser->>API: "POST /api/v1/documents/{doc_id}/finalize"
    API->>Store: "Verify magic bytes + SHA-256"
    API->>Queue: "Enqueue parse + detect job"
    API-->>Browser: "202 Accepted"

    Queue->>Host: "Claim job (org_id, doc_id, object_key)"
    Host->>Store: "Download encrypted blob to RAM tmpfs"
    Host->>Worker: "Launch gVisor runsc (--network=none --read-only)"
    Worker->>Worker: "Pre-flight + Extract NormalizedDocument"
    Worker->>Worker: "OCR + Tier-0 + ONNX Detect + Classify"
    Worker-->>Host: "DetectedEntityCandidate[] (masked_preview + value_hmac only)"
    Host->>API: "Persist zero-PII entity metadata under tenant RLS"

    Browser->>API: "GET /entities + PATCH overrides + POST /manual-boxes"
    Browser->>API: "POST /documents/{doc_id}/sanitize (Idempotency-Key)"
    API->>Queue: "Enqueue forensic sanitize job"
    Queue->>Host: "Claim sanitize job + RedactionDecision[]"
    Host->>Worker: "Launch gVisor runsc (--network=none)"
    Worker->>Worker: "Forensic sanitize + PostExportVerifier"
    alt "Verification Passed"
        Worker-->>Host: "RedactionOutput + clean artifact in tmpfs"
        Host->>Store: "Upload sanitized artifact + certificate"
        Host->>API: "Mark completed + write audit_events"
        Browser->>API: "GET /sanitizations/{op_id} -> 5m pre-signed GET URL"
    else "Residual Match / Metadata Leak"
        Worker-->>Host: "ForensicVerificationError (DOC_REDACTION_VERIFICATION_FAILED)"
        Host->>Host: "Zeroize tmpfs; discard artifact"
        Host->>API: "Fail-closed error status + audit event"
    end
```

### 3.2 Multi-Layer PII Detection & Classification Pipeline

Detection runs inside `doc-worker` with zero network access (`MODEL_DIR` pre-loaded with SHA-pinned INT8/UINT8 ONNX weights). Tier-0 deterministic validators execute in `<2 ms/page` and take precedence over ML NER during greedy span overlap resolution.

```mermaid
flowchart LR
    ND["NormalizedDocument (spans + full_text + hidden_layers_found)"] --> TRIAGE["Page Triage (Native vs Scanned)"]
    TRIAGE -->|"Digital Text"| SPAN["Layout-Sorted TextSpans"]
    TRIAGE -->|"Scanned / Low Text"| IMG["Image Guard (MAX_IMAGE_PIXELS, <=2K, Deskew)"]
    IMG --> OCR["RapidOCR ONNX / Tesseract 5 (<0.80 -> attention)"]
    OCR -->|"Inverse Affine BBox"| SPAN

    SPAN --> NORM["Digit & Text Normalizer (Devanagari -> ASCII)"]
    NORM --> T0["Tier-0 Validators"]
    NORM --> ONNX["Offline ONNX NER (Chitragupta / GLiNER-PII-base)"]

    subgraph Tier0Rules["Tier-0 Deterministic Checks"]
        AAD["Aadhaar: 12d [2-9], Verhoeff D5, XXXX XXXX 1234"]
        PAN["PAN: 10-char + 4th taxpayer code"]
        GST["GSTIN: State + PAN + Z + mod-36 check"]
        FIN["IFSC, UPI VPA, Luhn Card, IN Mobile, Secrets/JWT"]
    end

    T0 --> Tier0Rules
    Tier0Rules --> MERGE["Greedy Overlap Resolver (Checksum > Regex > ONNX)"]
    ONNX --> MERGE
    MERGE --> CLS["Context Classifier (Category + Label Proximity + UTR Suppression)"]
    CLS --> OUT["DetectedEntityCandidate (masked_preview + value_hmac, ZERO raw PII)"]
```

### 3.3 Forensic Redaction & Fail-Closed Verification Pipeline

Every format undergoes destructive structural sanitization rather than visual masking, followed by an independent from-scratch re-inspection (`PostExportVerifier`). Any single residual match aborts export with `DOC_REDACTION_VERIFICATION_FAILED`.

```mermaid
flowchart TD
    IN["Input Artifact + RedactionDecision[] + Manual Boxes"] --> FMT{"Format Router"}

    FMT -->|"PDF"| PDF1["Touched Pages: 300-DPI Rasterize (pypdfium2 + Pillow)"]
    PDF1 --> PDF2["Burn #000000 or XXXX XXXX 1234 (+2pt pad, paranoid all-page opt)"]
    PDF2 --> PDF3["pikepdf.Pdf.new() Rebuild (Drop %%EOF, /Info, XMP, /Annots, /AcroForm, /JavaScript, /AA, /OpenAction, /EmbeddedFiles)"]

    FMT -->|"DOCX"| DOCX1["defusedxml + lxml Parse"]
    DOCX1 --> DOCX2["Accept w:ins; Excise w:del, w:delText, w:rsid*"]
    DOCX2 --> DOCX3["Strip comments.xml, core.xml, custom.xml, headers/footers/footnotes/OLE"]
    DOCX3 --> DOCX4["Reverse-Offset Formatting-Preserving Redaction"]

    FMT -->|"XLSX / CSV"| XLSX1["openpyxl + defusedxml Inspect"]
    XLSX1 --> XLSX2["Drop hidden/veryHidden sheets, defined names, comments, properties"]
    XLSX2 --> XLSX3["OWASP CSV Prefix Escape (=, +, -, @, tab, CR)"]

    FMT -->|"TXT"| TXT1["Deterministic Offset Mask/Redact"]

    PDF3 --> VER["PostExportVerifier (Re-open Exported File from Scratch)"]
    DOCX4 --> VER
    XLSX3 --> VER
    TXT1 --> VER

    VER --> V1["Native Text Extract (pypdfium2 / pdfplumber / pdftotext)"]
    VER --> V2["pikepdf Structural /Info, XMP, Script & %%EOF Audit"]
    VER --> V3["OOXML Zip XML Grep (revisions, comments, hidden sheets, strings)"]
    VER --> V4["Fresh OCR Over Redacted Bounding Boxes"]

    V1 --> GATE{"All Checks Clean?"}
    V2 --> GATE
    V3 --> GATE
    V4 --> GATE

    GATE -->|"Yes (residual_matches = 0)"| PASS["VerificationReport(passed=True) -> Output + SHA-256"]
    GATE -->|"No (Any Residual Match)"| FAIL["Raise ForensicVerificationError -> DOC_REDACTION_VERIFICATION_FAILED"]
```

---

## 4. Multi-Tenant Data Isolation & PostgreSQL RLS

Every tenant-scoped table across the 22-table PostgreSQL 16 schema carries a non-null `organization_id UUID NOT NULL` with a leading index and enforces isolation at the database engine layer regardless of application bugs.

### Key Database Controls
- **Dual Database Roles:** `app_migrator` owns schema DDL in Alembic (`001_init_schema.py`); `app_runtime` is created with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` and executes all runtime API queries.
- **Forced RLS:** Every tenant table executes both `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and `ALTER TABLE ... FORCE ROW LEVEL SECURITY`.
- **Fail-Closed GUC Helper:** `app_current_org_id()` reads `NULLIF(current_setting('app.current_org_id', true), '')::uuid` and fails closed (returning zero rows) when unset or empty.
- **Transaction-Local Scope:** `with_tenant_tx()` issues `SELECT set_config('app.current_org_id', :org_id, true)` (`is_local = true`), ensuring connection pool reuse across organizations never leaks GUC state across transactions.
- **Vault & Audit Invariants:** `pseudonym_mappings` carries a database `CHECK` constraint forbidding `AADHAAR`, `PASSWORD`, `CVV`, `API_KEY`, and `PRIVATE_KEY`. `audit_events` is monthly partitioned with `REVOKE UPDATE, DELETE, TRUNCATE` from `app_runtime` and stores zero raw PII.

```mermaid
flowchart TB
    REQ["Authenticated Request (JWT org_id + role)"] --> RBAC["RBAC & Membership Check"]
    RBAC --> POOL["Async SQLAlchemy Engine (app_runtime: NOBYPASSRLS)"]
    POOL --> TX["BEGIN Transaction (with_tenant_tx)"]
    TX --> GUC["SELECT set_config('app.current_org_id', :org_id, true)"]
    GUC --> QUERY["Execute SQL on Tenant Table (leading organization_id index)"]
    QUERY --> RLS{"PostgreSQL FORCE RLS Policy"}
    RLS -->|"organization_id = app_current_org_id()"| MATCH["Return Org Rows Only"]
    RLS -->|"GUC Unset / Mismatched Org"| DENY["Fail-Closed: 0 Rows / Policy Violation"]
    MATCH --> COMMIT["COMMIT / ROLLBACK (Transaction-local GUC Auto-Cleared)"]
    DENY --> COMMIT
```

---

## 5. Security, Compliance & Ephemeral Lifecycle Guarantees

- **Zero Raw PII Persistence:** `detected_entities` stores `masked_preview` (e.g., `XXXX XXXX 1234`) and `value_hmac` (per-org keyed HMAC) only; `document_processing_jobs` and `audit_events` never contain extracted document text or raw PII values; `structlog` enforces root PII scrubbing on stdout.
- **Aadhaar Statutory Guard:** Aadhaar numbers are validated via Verhoeff D5, masked to last-4 (`XXXX XXXX 1234`), and blocked at both the application vault layer and database `CHECK` constraint from entering `pseudonym_mappings`.
- **24-Hour Ephemeral TTL:** Raw uploads and sanitized artifacts in object storage follow organization retention TTLs (default 24h) enforced by lifecycle cleanup and immediate `DELETE /api/v1/documents/{doc_id}` hard purge; worker `tmpfs` directories are zeroized immediately after each sandbox invocation.
- **Four-Eyes Approval & Hash-Chained Audit:** Sensitive policy actions (`REQUIRE_APPROVAL`) enforce distinct requester/approver constraints (`approval_requests` DB check), while `audit_events` maintains tamper-evident hash chains exportable for DPDP compliance reviews.

---

## 6. Related Architecture Decision Records (ADRs)

- [ADR 001: Tech Stack & India Data Residency](../adr/001-tech-stack-india-residency.md)
- [ADR 002: Non-AGPL PDF & OOXML Forensic Pipeline](../adr/002-non-agpl-pdf-ooxml-pipeline.md)
- [ADR 003: PostgreSQL RLS Multi-Tenant Isolation](../adr/003-rls-multi-tenant-isolation.md)
- [ADR 004: Zero-LiteLLM & Pin-Verified Supply Chain](../adr/004-zero-litellm-supply-chain.md)
