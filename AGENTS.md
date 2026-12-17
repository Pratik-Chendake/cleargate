# Engineering Invariants — Document Privacy & Safe-AI Workspace

> Internal codename only (`cleargate` workspace). Use neutral package scopes (`privacy-core`, `doc-worker`, `web-studio`) and keep public brand titles decoupled pending IP India Nice Class 9 & 42 clearance.

## 1. Standalone Clean-Room Mandate
- Build 100% independently inside this repository.
- NEVER inspect, reference, or import code/schemas from any external local repository.

## 2. Non-Negotiable Architecture & Security Rules
- **Two-Boundary Design:**
  - `apps/api` (`privacy-core`): Trusted FastAPI control plane (DB, KMS, RBAC, audit, quotas). NEVER import C/C++ document parsers.
  - `services/worker` (`doc-worker`): Ephemeral zero-egress sandbox (`--network=none`, `--read-only`, `--cap-drop=ALL`, RAM `tmpfs`). ZERO DB, KMS, or AI API credentials.
  - `apps/web` (`web-studio`): Static React 19 + Vite + Tailwind v4 + `pdfjs-dist` + `jszip` SPA. Zero secrets in `VITE_*`; strict CSP (`no-eval`).
- **Forbidden Packages (HARD BLOCK):**
  - NEVER import or install `PyMuPDF` (`fitz` — AGPL-3.0). Use `pikepdf` (MPL-2.0) + `pypdfium2` (Apache-2.0/BSD) + `pdfplumber` (MIT) + `Pillow` + `ReportLab` (BSD).
  - NEVER import or install `LiteLLM` or archived `llm-guard`.
  - NEVER load raw `.pkl`/`.pt` pickle weights; use SHA-pinned ONNX / safetensors only.
- **Forensic Redaction:**
  - NEVER draw black overlay boxes over live PDF text.
  - Touched PDF pages MUST use 300-DPI bitmap raster burn-in (`pypdfium2` + `Pillow`), fresh `pikepdf.Pdf.new()` object-tree rebuild, full strip (`/Info`, XMP, `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, `/OpenAction`), and fail-closed post-export verification (`DOC_REDACTION_VERIFICATION_FAILED`).
  - DOCX MUST use `defusedxml` + `lxml` to accept `w:ins`, excise `w:del`/`w:delText`/`w:rsid*`, and strip `comments.xml`/`core.xml`/`custom.xml`/headers/footers/OLE.
- **Aadhaar & Multi-Tenancy:**
  - Aadhaar validated with Verhoeff D5 and masked `XXXX XXXX 1234`; forbidden in `pseudonym_mappings`.
  - Every tenant table requires `organization_id UUID NOT NULL` leading index, `ENABLE + FORCE ROW LEVEL SECURITY`, `app_runtime` (`NOBYPASSRLS`), and transaction-local `set_config('app.current_org_id', :org_id, true)`.
- **Zero Real PII:** Use 100% synthetic test documents and fake credentials. Zero raw PII in stdout logs, `detected_entities`, `document_processing_jobs`, or `audit_events`.
- **India Residency:** Primary cloud target DigitalOcean Bangalore (`blr1`) + AWS Mumbai (`ap-south-1`).

## 3. Shared Contracts & File Ownership
- `contracts/openapi.yaml` and `contracts/worker_schemas.json` are owned exclusively by the Lead Orchestrator. Specialists MUST treat them as read-only contracts and edit ONLY their assigned directories.
- Every specialist handoff in `docs/handoffs/` must list: files modified, features implemented, exact tests run, verbatim output, known limitations, security concerns, and integration notes.
