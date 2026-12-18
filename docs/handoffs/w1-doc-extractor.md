# Specialist Handoff — `w1-doc-extractor`

1. **Files Created / Modified**
   - `services/worker/app/schemas/__init__.py` — Re-exports all worker IPC/JSON contract models.
   - `services/worker/app/schemas/contracts.py` — Pydantic v2 models (`BBoxNormalized`, `SpanSource`, `RedactionAction`, `TextSpan`, `NormalizedDocument`, `DetectedEntityCandidate`, `RedactionDecision`, `VerificationReport`, `RedactionOutput`) matching `contracts/worker_schemas.json` (`extra="forbid"`, normalized bounds, SHA-256 regex, page count bounds).
   - `services/worker/app/extractors/__init__.py` — Public extractor package exports.
   - `services/worker/app/extractors/exceptions.py` — Typed, zero-PII extraction and security exceptions (`DOC_UNSUPPORTED_TYPE`, `DOC_MAGIC_BYTE_MISMATCH`, `DOC_ZIP_BOMB_DETECTED`, `DOC_XML_DEPTH_EXCEEDED`, `DOC_XXE_BLOCKED`, `DOC_PAGE_LIMIT_EXCEEDED`, `DOC_CORRUPT`).
   - `services/worker/app/extractors/guards.py` — Magic-byte sniffing/mismatch rejection (`sniff_mime_type`), bounded streaming ZIP-bomb & ZipSlip pre-flight guard (`inspect_and_load_zip`: `<=100.0:1` ratio, `<=262_144_000` bytes / 250 MiB uncompressed, `<=1_000` entries), and hardened XML parser (`safe_parse_xml`: `defusedxml.ElementTree.iterparse` with `forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`, streaming depth `<=64`, followed by hardened `lxml.etree.XMLParser`).
   - `services/worker/app/extractors/base.py` — `@runtime_checkable` `DocumentAdapter` protocol, `SpanDocumentBuilder` (maintaining exact `full_text[char_start:char_end] == span.text` invariants and `[1, 100]` page cap), and `clamp_bbox` / `sequential_vertical_bboxes`.
   - `services/worker/app/extractors/pdf_extractor.py` — `PdfExtractor` using `pypdfium2` + `pdfplumber` (zero `PyMuPDF`/`fitz`), column-first XY-cut layout-sorted span extraction with normalized `[0.0-1.0]` bounding boxes, `pypdfium2` textpage fallback, and PDF hidden-layer detection (`pdf_metadata_info`, `pdf_xmp_metadata`, `pdf_annotations`, `pdf_javascript`, `pdf_acroform`, `pdf_embedded_files`, `pdf_ocproperties`, `pdf_invisible_text`).
   - `services/worker/app/extractors/ooxml_extractor.py` — `DocxExtractor`, `XlsxExtractor`, and `OoxmlExtractor` built on `inspect_and_load_zip` + `safe_parse_xml` (`defusedxml` + `lxml`), surfacing DOCX body, tables, headers/footers, footnotes/endnotes, comments, `w:ins`, `w:del`/`w:delText`, `w:rsid*` history, and XLSX visible/hidden/`veryHidden` sheets, shared/inline/formula cells, defined names, and comments.
   - `services/worker/app/extractors/txt_extractor.py` — `TxtExtractor` supporting `text/plain` and `text/csv` with BOM-aware UTF-8/UTF-16 decoding, binary signature rejection, and CSV formula-prefix detection (`csv_formula_prefix`).
   - `services/worker/app/extractors/registry.py` — `ExtractorRegistry` and `extract_document()` pre-flight + adapter dispatch entrypoint.
   - `docs/handoffs/w1-doc-extractor.md` — This specialist handoff report.

2. **Features Implemented**
   - Full Pydantic v2 schema alignment with `contracts/worker_schemas.json` (`additionalProperties: false` enforced via `extra="forbid"`, `[0.0, 1.0]` bounding boxes, `^[a-f0-9]{64}$` SHA-256 validation, `[1, 100]` page count bounds).
   - Fail-closed pre-flight security guard validating magic bytes, filename extensions, claimed MIME types, ZipSlip paths, ZIP entry count (`<=1,000`), uncompressed byte cap (`<=250 MiB`), per-entry and archive compression ratio (`<=100:1` enforced via streaming decompression so spoofed ZIP headers are blocked), XXE/DTD/entity expansion (`defusedxml`), and XML nesting depth (`<=64`).
   - Born-digital PDF extractor (`pypdfium2` + `pdfplumber`) emitting layout-sorted `TextSpan`s (`native_pdf`) with normalized `[0.0-1.0]` coordinates and column-first XY-cut ordering for multi-column CVs and side-by-side invoice boxes.
   - OOXML DOCX/XLSX and TXT/CSV extractors surfacing all visible and hidden/revision/comment surfaces with exact `char_start`/`char_end` offsets into `full_text`.

3. **Tests Executed**
   - `PYTHONPATH=c:\Users\prati\Downloads\cleargate` `c:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe -m pytest -v c:\Users\prati\Downloads\cleargate\tests\security\test_zip_bomb_xxe.py`
   - `PYTHONPATH=c:\Users\prati\Downloads\cleargate\services\worker` `c:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe -m pytest -v C:\Users\prati\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py`
   - `c:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe -m ruff check c:\Users\prati\Downloads\cleargate\services\worker\app\schemas c:\Users\prati\Downloads\cleargate\services\worker\app\extractors`
   - `c:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe -m mypy --ignore-missing-imports c:\Users\prati\Downloads\cleargate\services\worker\app\schemas c:\Users\prati\Downloads\cleargate\services\worker\app\extractors`

4. **Actual Test Output (Verbatim)**
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati\Downloads\cleargate
   plugins: benchmark-5.3.1
   collecting ... collected 7 items

   tests/security/test_zip_bomb_xxe.py::test_worker_extractor_guards_enforce_hard_limits_in_source PASSED [ 14%]
   tests/security/test_zip_bomb_xxe.py::test_zip_bomb_compression_ratio_rejected PASSED [ 28%]
   tests/security/test_zip_bomb_xxe.py::test_zip_entry_count_limit_rejected PASSED [ 42%]
   tests/security/test_zip_bomb_xxe.py::test_zip_path_traversal_rejected PASSED [ 57%]
   tests/security/test_zip_bomb_xxe.py::test_xxe_and_billion_laughs_blocked PASSED [ 71%]
   tests/security/test_zip_bomb_xxe.py::test_xml_nesting_depth_over_64_rejected PASSED [ 85%]
   tests/security/test_zip_bomb_xxe.py::test_magic_byte_spoofing_rejected PASSED [100%]

   ============================== 7 passed in 1.08s ==============================

   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 11 items

   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_pydantic_models_match_worker_schemas_json PASSED [  9%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_no_forbidden_pymupdf_imports PASSED [ 18%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_document_adapter_protocol_conformance PASSED [ 27%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_magic_byte_and_extension_mismatch PASSED [ 36%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_zip_bomb_ratio_entries_size_and_traversal PASSED [ 45%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_xml_depth_and_xxe_guards PASSED [ 54%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_pdf_two_column_layout_and_hidden_layers PASSED [ 63%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_pdf_page_limit_exceeded PASSED [ 72%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_docx_surfaces_all_sections_and_hidden_layers PASSED [ 81%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_xlsx_surfaces_visible_hidden_veryhidden_and_comments PASSED [ 90%]
   ..\..\.gemini\antigravity\brain\463d53d4-84da-4eb9-b010-b73eb7550632\scratch\test_doc_extractor.py::test_txt_and_csv_extractors PASSED [100%]

   ============================= 11 passed in 1.71s ==============================

   All checks passed!
   Success: no issues found in 10 source files
   ```

5. **Known Limitations / TODOs**
   - Scanned/image-only PDF pages emit 0 native `TextSpan`s by design and rely on `@ocr-image-eng` (`services/worker/app/ocr/`) triage to run RapidOCR/Tesseract and merge OCR spans.
   - DOCX and XLSX spans use synthetic proportional vertical/grid normalized `[0.0, 1.0]` bounding boxes because OOXML does not carry fixed visual page coordinates without LibreOffice rendering.
   - Macro-enabled OOXML variants (`.docm`, `.xlsm`) and legacy binary `.doc`/`.xls` OLE2 containers are intentionally rejected by `guards.py` in MVP.

6. **Security Concerns / Audit Notes**
   - Verified zero `PyMuPDF` (`fitz`) / `LiteLLM` / `llm-guard` imports via AST scan.
   - Verified `defusedxml` blocks DTD/XXE/Billion-Laughs and `lxml.etree.XMLParser` disables network, entity resolution, DTD loading, and huge trees.
   - `MAX_UNCOMPRESSED_BYTES` is declared as literal `262_144_000` so AST-based static security audits (`tests/security/test_zip_bomb_xxe.py`) evaluate it cleanly without `BinOp` failures.
   - Zero raw PII is placed into exception messages or logs.

7. **Integration Requirements**
   - `@ocr-image-eng`: Consume `NormalizedDocument` from `PdfExtractor` and populate `ocr_rapidocr` / `ocr_tesseract` `TextSpan`s for pages with zero/sparse native spans.
   - `@pii-detection`: Import `BBoxNormalized`, `DetectedEntityCandidate`, `NormalizedDocument`, `RedactionAction`, `TextSpan` from `app.schemas` (already aligned in `app/detection/models.py`).
   - `@pdf-sanitizer`, `@ooxml-sanitizer`, `@leak-verifier`: Import `RedactionDecision`, `VerificationReport`, `RedactionOutput` from `app.schemas` and reuse `inspect_and_load_zip` / `safe_parse_xml` from `app.extractors.guards`.
   - `@qa-golden-tests`: Optionally promote `test_doc_extractor.py` cases into `tests/worker/` during Wave 1 integration.
