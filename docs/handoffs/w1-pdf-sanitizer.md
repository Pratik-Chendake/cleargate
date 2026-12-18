# Specialist Handoff — `w1-pdf-sanitizer`

1. **Files Created / Modified**
   - `services/worker/app/redaction/models.py` — Contract-aligned Pydantic v2 models (`BBoxNormalized`, `RedactionDecision`, `VerificationReport`, `RedactionOutput`), TXT span/result models (`TextRedactionSpan`, `TxtRedactionOptions`, `TxtRedactionResult`), PDF sanitization/compression configs (`PdfCompressionConfig`, `PdfSanitizeOptions`), coercion helpers (`coerce_decision`, `coerce_text_span`, `normalize_uidai_mask`), and fail-closed exceptions (`ForensicRedactionError`, `ForensicVerificationError` with `error_code="DOC_REDACTION_VERIFICATION_FAILED"`).
   - `services/worker/app/redaction/pdf_forensic.py` — `PdfForensicSanitizer` and `sanitize_pdf` implementing selective 300-DPI bitmap raster burn-in via `pypdfium2` + `Pillow` (`+2pt` padding, `#000000` blackout, UIDAI `XXXX XXXX 1234` label rendering, `paranoid_rasterize_all_pages` toggle, `auto`/`jpeg`/`flate`/`png`/`ccitt` compression tuning), fresh `pikepdf.Pdf.new()` object-tree rebuild eliminating incremental `%%EOF` history and stripping `/Info`, XMP `/Metadata` (`xmpMM:History`), `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, `/OpenAction`, `/Names`, and built-in fail-closed structural + native-text verification (plus optional `PostVerifierHook`).
   - `services/worker/app/redaction/txt_redactor.py` — `TxtForensicRedactor`, `redact_text`, and `redact_txt_file` implementing deterministic reverse-offset text redaction, leak-proof overlap merging, UIDAI `XXXX XXXX 1234` masking (with strict `redact` toggle), `MASK_LAST4` / `PSEUDONYMIZE` / `REDACT` / `IGNORE` actions, atomic file writes, and SHA-256 hashing.
   - `docs/handoffs/w1-pdf-sanitizer.md` — This specialist handoff report.

2. **Features Implemented**
   - **300-DPI Selective Raster Burn-In (`pypdfium2` + `Pillow`):** Only pages with active (`action != "IGNORE"`) redaction decisions are rasterized by default (`paranoid_rasterize_all_pages=True` rasterizes all pages). Coordinates map normalized `[0.0, 1.0]` top-left bounding boxes to 300-DPI pixels with `ceil(padding_pt * dpi / 72.0)` (`+2pt` default = `9px` at 300 DPI) blackout coverage, solid `#000000` burn-in, optional centered `#FFFFFF` labels (auto-sized so text never overflows the blackout box), and UIDAI `XXXX XXXX 1234` formatting for `AADHAAR` in `mask_last4` mode.
   - **Compression Tuning:** Supports `auto` (selects lossless `png` FlateDecode `/Predictor 15` for low-color/bilevel born-digital pages and `jpeg` DCTDecode for high-color scanned pages, automatically down-converting grayscale pages to 1-channel `DeviceGray`), plus explicit `jpeg`, `flate`, `png`, and `ccitt` (1-bit packed `FlateDecode`) modes.
   - **Fresh `pikepdf.Pdf.new()` Tree Rebuild & Stripping:** Constructs a brand-new PDF container (`linearize=False`, `ObjectStreamMode.generate`) so incremental `%%EOF` update chains and orphan objects cannot survive (`%%EOF` count == 1, `startxref` count == 1). Untouched pages are stripped of `/Annots`, `/AA`, `/Metadata`, `/PieceInfo`, `/StructParents`, `/B`, `/Tabs`, `/PresSteps`, `/Properties`, and nested `/OC`/`/A`/`/JS`/`/JavaScript`/`/EF` resource keys; trailer `/Info` and catalog `/Metadata`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/JS`, `/AA`, `/OpenAction`, `/StructTreeRoot`, `/MarkInfo`, `/PieceInfo`, and `/Names/{EmbeddedFiles,JavaScript,JS,AP,URLS}` are stripped followed by `remove_unreferenced_resources()`.
   - **Fail-Closed Verification & `PostExportVerifier` Interoperability:** `sanitize_pdf` accepts `app.schemas.contracts.RedactionDecision` (via `coerce_decision`) and an optional `post_verifier` callback returning `app.redaction.verifier.VerificationReport`. When no external verifier is supplied, `verify_structural_and_native_text` inspects `%%EOF`/`startxref` counts, trailer/catalog/page/indirect-object metadata/scripts, and native text extraction on rasterized pages, deleting the output file and raising `ForensicVerificationError` (`DOC_REDACTION_VERIFICATION_FAILED`) on failure.
   - **Deterministic TXT Redactor:** Resolves overlaps safely (merging partial overlaps to `REDACT` so no intermediate character slices leak), applies replacements in reverse character-offset order, writes atomically, and emits zero raw PII in logs.
   - **Forbidden Package Compliance:** Zero imports of `PyMuPDF`/`fitz`, `LiteLLM`, or `llm-guard`.

3. **Tests Executed**
   - Lint: `& services/worker/.venv/Scripts/python.exe -m ruff check services/worker/app/redaction/models.py services/worker/app/redaction/pdf_forensic.py services/worker/app/redaction/txt_redactor.py`
   - Typecheck: `& services/worker/.venv/Scripts/python.exe -m mypy services/worker/app/redaction/models.py services/worker/app/redaction/pdf_forensic.py services/worker/app/redaction/txt_redactor.py`
   - Verification Suite (synthetic booby-trapped 3-page PDF with XMP `xmpMM:History`, `/Info`, `/Annots`, `/Outlines`, `/AcroForm`, `/OCProperties`, `/Names/{EmbeddedFiles,JavaScript}`, `/OpenAction`, `/AA`, `/Rotate 90`, and appended incremental `%%EOF` revision; all 5 compression modes; fail-closed verification deletion; TXT overlap/reverse-offset tests; AST forbidden-import scan; `contracts/worker_schemas.json` alignment; and live integration with `app.schemas.contracts` + `app.redaction.verifier.PostExportVerifier`):
     `& services/worker/.venv/Scripts/python.exe -m pytest "C:\Users\prati\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py" -v`

4. **Actual Test Output (Verbatim)**
   ```text
   All checks passed!
   Success: no issues found in 3 source files
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 7 items

   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_pdf_forensic_selective_raster_and_tree_rebuild PASSED [ 14%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_pdf_paranoid_all_page_rasterize_and_compressions PASSED [ 28%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_pdf_fail_closed_verification_deletes_output PASSED [ 42%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_txt_redactor_deterministic_and_overlap_safe PASSED [ 57%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_forbidden_imports_absent PASSED [ 71%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_contract_schema_alignment PASSED [ 85%]
   ..\..\.gemini\antigravity\brain\7389a216-cc83-4ac0-9f42-bfc38fa9092c\scratch\test_pdf_txt_forensic.py::test_integration_with_schemas_and_post_export_verifier PASSED [100%]

   ============================== 7 passed in 9.35s ==============================
   ```

5. **Known Limitations / TODOs**
   - `ccitt` compression mode writes 1-bit `BitsPerComponent=1` pixels encoded with `FlateDecode` rather than raw TIFF CCITT Group 4 (`CCITTFaxDecode`) strips for maximum cross-viewer reliability; Group 4 strip extraction can be added in Wave 2 if strict CCITT byte budgets are needed on large scanned TIFF/PDF batches.
   - Standalone `sanitize_pdf(...)` without a `post_verifier` callback performs structural + native-text verification and sets `ocr_recheck_passed=False` (because OCR recheck lives in `app.redaction.verifier.PostExportVerifier`). Always wire `PostExportVerifier.verify` as `post_verifier` in the worker orchestration pipeline.
   - Because `tests/worker/**` is owned by `@qa-golden-tests`, permanent unit tests for `pdf_forensic.py` and `txt_redactor.py` should be migrated/added there during Wave 1 integration.

6. **Security Concerns / Audit Notes**
   - **Zero raw PII logging:** Verified via `caplog` assertion in tests; loggers emit only page counts, decision counts, and output SHA-256 digests.
   - **Fail-closed semantics:** On any structural violation, residual native text on a rasterized page, or failing `post_verifier` report, the output PDF is unlinked before raising `ForensicVerificationError`.
   - **Untouched pages:** When `paranoid_rasterize_all_pages=False`, untouched pages retain their original vector content streams (after stripping `/Annots`, `/AA`, `/Metadata`, `/PieceInfo`, `/Properties`/OCGs, and action dicts). If an organization requires defense-in-depth against hidden vector text outside detected entities (e.g., white-on-white or clipped text on unannotated pages), set `paranoid_rasterize_all_pages=True`.

7. **Integration Requirements**
   - Wire `services/worker/app/redaction/verifier.py:PostExportVerifier.verify` as the `post_verifier` hook when invoking `PdfForensicSanitizer.sanitize(...)` (validated in `test_integration_with_schemas_and_post_export_verifier`).
   - Re-export `PdfForensicSanitizer`, `sanitize_pdf`, `TxtForensicRedactor`, `redact_text`, `redact_txt_file`, and models in `services/worker/app/redaction/__init__.py` during Lead Wave 1 integration if desired.
   - Align `services/worker/app/perf/runtime_config.py` compression selector output with `PdfCompressionConfig.compression` (`"jpeg" | "flate" | "png" | "ccitt"`) in the worker orchestrator.
