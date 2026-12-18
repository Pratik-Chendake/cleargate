# Specialist Handoff — `w1-ocr-image-eng`

1. **Files Created / Modified**
   - `services/worker/app/ocr/__init__.py` — Public package exports for OCR triage, preprocessing, engines, pipeline, and Pydantic models.
   - `services/worker/app/ocr/models.py` — Pydantic v2 schemas (`BBoxNormalized`, `TextSpan`, `PageTriageDecision`, `PageTriageMetrics`, `PageTriageResult`, `AffineTransform2D`, `ImageSafetyConfig`, `PreprocessConfig`, `OCRDetection`, `OCRConfidenceFlag`, `OCRPageResult`) matching `contracts/worker_schemas.json` (`extra="forbid"`) and defining `LOW_CONFIDENCE_THRESHOLD = 0.80`.
   - `services/worker/app/ocr/triage.py` — Page-level triage (`triage_page_metrics`, `triage_pdf_page_from_pdfplumber`, `triage_pdf_page_from_pypdfium2`, `triage_pdf_document`, `render_pdf_page_to_pil`) routing pages to `native_text`, `ocr_required`, or `hybrid_ocr` using `pypdfium2`/`pdfplumber` (zero PyMuPDF/fitz).
   - `services/worker/app/ocr/preprocess.py` — Image safety guard (`PIL.Image.MAX_IMAGE_PIXELS` decompression-bomb cap, byte-size/format checks, EXIF transpose, RGBA/CMYK normalization), >2K downscaling into 1080p–2K (`LANCZOS`), projection-profile deskew angle estimation + affine rotation, contrast normalization + mild sharpening, and `AffineTransform2D` inverse-matrix coordinate mapping back to normalized `[0.0, 1.0]` page boxes.
   - `services/worker/app/ocr/engine.py` — `OCREngine` `@runtime_checkable` protocol, reading-order line clustering/sorting, `char_start`/`char_end` offset calculation, and `<0.80` amber human-review flagging (`flag_low_confidence_spans`, `assemble_ocr_page_result`).
   - `services/worker/app/ocr/rapidocr_adapter.py` — `RapidOCREngine` CPU ONNX adapter (`rapidocr-onnxruntime`) supporting offline `RAPIDOCR_MODEL_DIR` / explicit `.onnx` paths (zero `.pkl`/`.pt` weights).
   - `services/worker/app/ocr/tesseract_adapter.py` — `TesseractSubprocessEngine` invoking Tesseract 5 (`shell=False`, stdin/stdout PNG->TSV with zero temp files, `lang` regex validation, `csv.QUOTE_NONE` TSV parsing, word/line grouping).
   - `services/worker/app/ocr/pipeline.py` — `OCRPipeline` orchestrating triage, safety preprocessing, primary/fallback CPU OCR execution, inverse-affine coordinate projection, and `<0.80` amber review flagging.
   - `services/worker/app/ocr/test_ocr.py` — Unit, invariant, and live integration tests covering forbidden imports, triage routing, image safety caps, >2K downscale, deskew + inverse-affine round-trip accuracy, RapidOCR/Tesseract adapters, live `pypdfium2`/`pdfplumber`/`rapidocr_onnxruntime` PDF triage & OCR, contract compatibility, and zero-PII logging.
   - `docs/handoffs/w1-ocr-image-eng.md` — This specialist handoff document.

2. **Features Implemented**
   - **Page-Level Triage (`triage.py`):** Evaluates native character count, alphanumeric density, garbled/CID/PUA character ratio, embedded font presence, and non-double-counted image area coverage (`100x100` occupancy grid) to classify pages as `NATIVE_TEXT`, `OCR_REQUIRED`, or `HYBRID_OCR` (`needs_ocr == True` for `OCR_REQUIRED` and `HYBRID_OCR`).
   - **Image Safety Guard & Preprocessing (`preprocess.py`):** Enforces `ImageSafetyConfig` (`max_image_pixels=40_000_000` via `PIL.Image.MAX_IMAGE_PIXELS` + `DecompressionBombWarning` escalation, `max_file_bytes=50 MiB`, format allowlist), downscales images with `max(w, h) > 2048` into 1080p–2K (`downscale_target_dim`, default `2048`), applies Otsu + coarse-to-fine horizontal projection concentration deskewing, applies autocontrast/unsharp mask, and stores the exact 3x3 homogeneous `forward_matrix` and `inverse_matrix` in `AffineTransform2D` so `map_quad_to_normalized_bbox` / `map_rect_to_normalized_bbox` map OCR boxes back to `[0.0, 1.0]` original page space.
   - **CPU OCR Engines & Amber Flagging (`engine.py`, `rapidocr_adapter.py`, `tesseract_adapter.py`, `pipeline.py`):** Implements `OCREngine` protocol with `RapidOCREngine` (ONNX CPU, offline model dir support) and `TesseractSubprocessEngine` (Tesseract >= 5, `shell=False`, stdin/stdout TSV). Sorts spans in natural reading order (`page_text[char_start:char_end] == span.text`), emits contract-compliant `TextSpan`s (`extra="forbid"`), and generates `OCRConfidenceFlag` (`severity="amber"`, `requires_human_attention=True`) for every span with `confidence < 0.80`.

3. **Tests Executed**
   - `Set-Location services/worker; .\.venv\Scripts\python.exe -m pytest app/ocr/test_ocr.py -v`
   - `.\.venv\Scripts\python.exe -m ruff check app/ocr`
   - `.\.venv\Scripts\python.exe -m mypy app/ocr`
   - Executed in `services/worker\.venv` (Python 3.12.16 with live `pypdfium2`, `pdfplumber`, `rapidocr-onnxruntime`, `onnxruntime`, `reportlab`, `pytest`, `ruff`, `mypy`). Tesseract subprocess invocation in `test_tesseract_tsv_parser_and_subprocess_adapter` uses a fake subprocess runner because the external `tesseract` CLI binary is not installed on the Windows host.

4. **Actual Test Output (Verbatim)**
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati\Downloads\cleargate\services\worker
   configfile: pyproject.toml
   plugins: benchmark-5.3.1
   collecting ... collected 11 items

   app/ocr/test_ocr.py::test_forbidden_imports_and_shell_usage PASSED       [  9%]
   app/ocr/test_ocr.py::test_triage_decisions_native_scanned_garbled_hybrid PASSED [ 18%]
   app/ocr/test_ocr.py::test_triage_overlapping_images_and_pdfplumber_adapter PASSED [ 27%]
   app/ocr/test_ocr.py::test_image_safety_guard_rejects_decompression_bomb_and_oversized_bytes PASSED [ 36%]
   app/ocr/test_ocr.py::test_downscale_over_2k_to_1080p_2k_and_rgba_normalization PASSED [ 45%]
   app/ocr/test_ocr.py::test_deskew_estimation_and_inverse_affine_bbox_roundtrip PASSED [ 54%]
   app/ocr/test_ocr.py::test_rapidocr_adapter_protocol_and_offline_config PASSED [ 63%]
   app/ocr/test_ocr.py::test_tesseract_tsv_parser_and_subprocess_adapter PASSED [ 72%]
   app/ocr/test_ocr.py::test_pipeline_amber_review_flagging_contract_and_zero_pii_logs PASSED [ 81%]
   app/ocr/test_ocr.py::test_pipeline_fallback_on_low_confidence PASSED     [ 90%]
   app/ocr/test_ocr.py::test_live_pypdfium2_pdfplumber_and_rapidocr PASSED  [100%]

   ============================= 11 passed in 10.16s ==============================
   ---RUFF---
   All checks passed!
   ---MYPY---
   Success: no issues found in 9 source files
   ```

5. **Known Limitations / TODOs**
   - Live `tesseract` >= 5 CLI binary execution (including Indian-script/English mixed scans) could not run on the Windows host (`tesseract` binary not installed) and should be exercised in the Linux worker container (`services/worker/Dockerfile`).
   - `TesseractSubprocessEngine` defaults `line_confidence_agg="min"` so any low-confidence word within a line triggers `<0.80` amber review; adjust to `"weighted_mean"` or `granularity="word"` if noisy punctuation tokens cause excessive amber alerts in golden-corpus benchmarking.
   - `test_ocr.py` lives under `services/worker/app/ocr/` to respect Wave 1 file ownership; Lead/QA may optionally move or mirror it into `tests/worker/` at integration.

6. **Security Concerns / Audit Notes**
   - **No PyMuPDF / Pickle:** AST test verifies zero imports of `fitz`, `pymupdf`, `litellm`, `llm_guard`, or `pickle`, and zero `shell=True` subprocess calls in `services/worker/app/ocr/`.
   - **Decompression Bomb & Format Guard:** `load_safe_image` temporarily sets `PIL.Image.MAX_IMAGE_PIXELS` during decode; if multi-threaded decoding runs concurrently with different `ImageSafetyConfig` limits, the explicit post-header `w * h > cfg.max_image_pixels` check enforces per-call limits before `.load()` while `Image.MAX_IMAGE_PIXELS` acts as a process-wide ceiling.
   - **Zero Raw PII Logging:** Only structural counts, dimensions, skew angles, engine names, and aggregate confidence scores are logged via `logging`.
   - **Subprocess Safety:** `TesseractSubprocessEngine` passes PNG bytes via `stdin` (no temp files on disk) and validates `lang` against `^[A-Za-z0-9_+]{2,32}$` before calling `subprocess.run(..., shell=False)`.

7. **Integration Requirements**
   - `@doc-extractor` / worker orchestrator can invoke `OCRPipeline.triage_pdf(...)` or `triage_pdf_page_from_pypdfium2(...)` / `triage_pdf_page_from_pdfplumber(...)` during extraction, and pass `OCRPageResult.spans` (contract-compatible `TextSpan` models) into `NormalizedDocument.spans`.
   - `@pii-detection` / API serialization should map `OCRPageResult.low_confidence_flags` (or spans where `confidence < 0.80`) into `requires_human_attention = True` for amber UI highlighting.
   - `@leak-verifier` can reuse `OCRPipeline.process_image(...)` for fresh post-redaction OCR verification over rasterized output pages.
   - `@infra-devops` should ensure `tesseract-ocr` (>= 5.x) and pre-downloaded RapidOCR ONNX models (`RAPIDOCR_MODEL_DIR`) are baked into the zero-egress worker image (`--network=none`).
