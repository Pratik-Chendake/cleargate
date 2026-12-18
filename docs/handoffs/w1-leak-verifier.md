# Specialist Handoff — `w1-leak-verifier`

1. **Files Created / Modified**
   - `services/worker/app/redaction/verifier.py` — Fail-closed `PostExportVerifier`, `ForensicVerificationError` (`DOC_REDACTION_VERIFICATION_FAILED`), `VerificationReport`, `RedactionDecisionRef`, `RedactedTargetSpec`, and `verify_exported_artifact()` across PDF, DOCX, XLSX, CSV, and TXT.
   - `services/worker/app/lifecycle/__init__.py` — Public lifecycle package exports.
   - `services/worker/app/lifecycle/tmpfs_cleanup.py` — `JobTempWorkspace` (`0o700` isolated per-job workspace with traversal/symlink containment and guaranteed zero-fill teardown), `secure_wipe_file()`, `secure_wipe_tree()`, `reap_stale_tmpfs_workspaces()`, and `TmpfsCleanupReport`.
   - `services/worker/app/lifecycle/ttl_sweeper.py` — TTL sweeper job contract (`TTL_SWEEP_JOB_NAME = "lifecycle.ttl_sweep"`, `RetentionPolicyConfig`, `ExpiredArtifactRecord`, `TTLSweepRequest`, `TTLSweepResult`, `TTLSweepFailure`, `ExpiredArtifactStore`, `ObjectStorageDeleter`, `AuditSink`, `TTLSweeper`, and `build_ttl_sweep_job_spec()`).
   - `docs/handoffs/w1-leak-verifier.md` — This specialist handoff report.

2. **Features Implemented**
   - **Fail-Closed `PostExportVerifier` (`services/worker/app/redaction/verifier.py`):**
     - Re-opens exported artifacts from scratch and validates format + magic bytes before returning a strict `VerificationReport` matching `contracts/worker_schemas.json` (`additionalProperties: false`: `passed`, `residual_matches`, `metadata_stripped`, `hidden_layers_stripped`, `ocr_recheck_passed`, `errors`).
     - Raises `ForensicVerificationError` (inheriting from `app.redaction.models.ForensicVerificationError` when present, exposing both `.code` and `.error_code` = `"DOC_REDACTION_VERIFICATION_FAILED"`) on any failure when `raise_on_fail=True`.
     - Zero raw PII in logs, `VerificationReport.errors`, or exception details (target hits emit only `target_idx` and 12-char SHA-256 diagnostic fingerprints).
     - **PDF:** Checks `%PDF-` magic bytes, enforces single `%%EOF` and single `startxref` (detecting incremental update history), runs `pikepdf` structural inspection (`/Info`, `/Metadata` XMP, `/Outlines`, `/AcroForm`, `/OCProperties`, `/JavaScript`, `/JS`, `/AA`, `/OpenAction`, `/EmbeddedFiles`, `/StructTreeRoot`, `/Names`, per-page `/Annots`/`/AA`/`/PieceInfo`, indirect action/embedded/metadata objects, and non-image stream scans), runs native text extraction across `pypdfium2`, `pdfplumber`, and `pdftotext` (when present on PATH), enforces zero native text on touched pages (`require_zero_native_text_on_touched_pages=True`), and runs fresh 300-DPI OCR (`RapidOCR` / `pytesseract` / injected `OCREngine`) over redacted normalized bounding-box coordinates (`_is_expected_burn_label` allows burned `[<ENTITY> REDACTED]` / `[REDACTED]` labels when `redacted_targets` is omitted while failing on any leaked text or missing OCR engine).
     - **DOCX:** Enforces zip-bomb bounds (`<=1000` entries, `<=250 MiB`, `<=100:1` ratio), rejects `<!DOCTYPE`/`<!ENTITY` XXE/DTD payloads using `defusedxml` (with hardened `lxml` fallback if configured), flags residual `docProps/core.xml`, `docProps/custom.xml`, sensitive `docProps/app.xml` fields, `word/comments*.xml`, headers/footers, footnotes/endnotes, `word/embeddings/`, `word/activeX/`, `customXml/`, `docProps/thumbnail.*`, `w:ins`/`w:del`/`w:delText`/`w:moveFrom`/`w:moveTo`, `w:rsid*` attributes, `w:vanish`/`w:webHidden`, `oleObject`, and residual target matches in extracted/raw XML.
     - **XLSX & CSV:** Inspects XLSX zip archives with zip-bomb and XML XXE guards + `openpyxl` secondary check (`hidden`/`veryHidden` sheets, `definedNames`, `comments*.xml`/`threadedComments/`, `embeddings/`, `revisions/`, `externalLinks/`, `vbaProject.bin`, `docProps/core.xml`/`custom.xml`, and cell/XML text matches); inspects CSV rows for residual targets, NUL bytes, and unescaped OWASP formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, including whitespace-prefixed smuggling).
     - **TXT:** Checks for NUL bytes and normalized/compact target matches.
     - Callable hook (`PostExportVerifier.__call__`) verified directly with `app.redaction.pdf_forensic.sanitize_pdf(..., post_verifier=...)`.
   - **Ephemeral `tmpfs` Cleanup & TTL Sweeper Job Contract (`services/worker/app/lifecycle/`):**
     - `JobTempWorkspace` isolates per-job `input/`, `work/`, `output/` directories with `0o700` permissions, strict `Path.resolve()` containment (`TmpfsSecurityError` on `..` or absolute paths), symlink-safe `secure_wipe_file`/`secure_wipe_tree` (zero-fill overwrite before `unlink()` without following symlinks), and guaranteed teardown on exception.
     - `reap_stale_tmpfs_workspaces()` sweeps abandoned `job_*` directories older than `max_age_seconds` (default 900s).
     - `TTLSweeper` + Pydantic v2 contracts (`RetentionPolicyConfig`, `ExpiredArtifactRecord`, `TTLSweepRequest`, `TTLSweepResult`, `TTLSweepFailure`) enforce `{organization_id}/` prefix validation, dry-run mode, delete-storage-before-DB-purge ordering so failed deletes never orphan blobs, stale tmpfs reaping, and zero-PII `AuditSink` reporting.

3. **Tests Executed**
   - Ruff lint check:
     `services\worker\.venv\Scripts\ruff.exe check services\worker\app\redaction\verifier.py services\worker\app\lifecycle`
   - Mypy strict check:
     `services\worker\.venv\Scripts\mypy.exe services\worker\app\redaction\verifier.py services\worker\app\lifecycle`
   - Comprehensive unit + peer-sanitizer integration pytest suite (in scratch `test_verifier_and_lifecycle.py` with `PYTHONPATH=services/worker`, covering clean/leaky PDFs, incremental `%%EOF`, `/Info`/XMP/JS, OCR residual leak, fail-closed missing OCR engine, DOCX revisions/comments/XXE, XLSX hidden sheets/definedNames, CSV OWASP formula smuggling, TXT, `PdfForensicSanitizer` + `sanitize_docx` + `sanitize_xlsx` + `sanitize_csv` -> `PostExportVerifier` integration, `tmpfs` zero-fill & traversal prevention, stale reaper, and `TTLSweeper` ordering):
     `services\worker\.venv\Scripts\python.exe -m pytest -v C:\Users\prati\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py`
   - Forbidden package & license check:
     `services\worker\.venv\Scripts\python.exe infra\scripts\check_licenses_and_forbidden.py`

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   Success: no issues found in 4 source files
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 13 items

   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_pdf_clean_raster_passes_and_matches_schema PASSED [  7%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_pdf_black_box_over_live_text_fails_closed_no_pii_in_errors PASSED [ 15%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_pdf_incremental_eof_and_metadata_and_scripts_fail PASSED [ 23%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_pdf_ocr_residual_leak_fails PASSED [ 30%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_pdf_missing_ocr_engine_fails_closed PASSED [ 38%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_docx_clean_and_forensic_failures PASSED [ 46%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_docx_xxe_rejected PASSED [ 53%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_xlsx_and_csv_and_txt PASSED [ 61%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_verifier_callable_hook_and_models_exception_inheritance PASSED [ 69%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_end_to_end_peer_sanitizers_pass_post_export_verifier PASSED [ 76%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_tmpfs_workspace_shreds_and_prevents_traversal PASSED [ 84%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_tmpfs_reaper_skips_fresh_and_wipes_stale PASSED [ 92%]
   ..\..\.gemini\antigravity\brain\ba626e65-9913-46e2-aef0-28e515707031\scratch\test_verifier_and_lifecycle.py::test_ttl_sweeper_fail_safe_ordering_and_tenant_prefix PASSED [100%]

   ============================= 13 passed in 11.32s =============================
   ```
   ```text
   [POLICY PASS] Zero forbidden packages, boundary violations, AGPL licenses, or .pkl/.pt weights found.
   ```

5. **Known Limitations / TODOs**
   - `pdftotext` binary (`poppler-utils`) was not installed on the local Windows host PATH, so the `pdftotext` secondary CLI branch was skipped via `shutil.which("pdftotext")` while `pypdfium2` and `pdfplumber` both executed live. Install `poppler-utils` in the Linux worker container image to enable the 3rd independent PDF text extractor in production.
   - `TTLSweeper` defines the worker/control-plane contract (`ExpiredArtifactStore`, `ObjectStorageDeleter`, `AuditSink`); concrete Postgres/S3 Procrastinate task wiring belongs in `apps/api` (`worker.purge_expired`).

6. **Security Concerns / Audit Notes**
   - Zero forbidden packages (`PyMuPDF`/`fitz`, `LiteLLM`, `llm-guard`, `.pkl`/`.pt` weights) are imported anywhere.
   - `PostExportVerifier` fails closed on missing dependencies, malformed XML/PDF/ZIP inputs, `DOC_REDACTION_VERIFICATION_FAILED`, or missing OCR engines when PDF redaction coordinates are present.
   - `JobTempWorkspace` and `secure_wipe_tree` avoid following symlinks and zero-fill files prior to unlinking.

7. **Integration Requirements**
   - `PdfForensicSanitizer.sanitize(..., post_verifier=PostExportVerifier())` works out of the box (verified in `test_end_to_end_peer_sanitizers_pass_post_export_verifier`). For maximum leak coverage, callers orchestrating PDF/DOCX/XLSX/CSV/TXT sanitization should pass `redacted_targets` (original redacted strings) into `PostExportVerifier.verify(...)`.
   - `apps/api` Procrastinate scheduler (`worker.purge_expired` / `lifecycle.ttl_sweep`) should bind `ExpiredArtifactStore` and `ObjectStorageDeleter` adapters to `app.lifecycle.TTLSweeper` and `build_ttl_sweep_job_spec()`.
