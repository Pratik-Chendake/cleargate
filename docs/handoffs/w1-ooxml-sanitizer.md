# Specialist Handoff — `w1-ooxml-sanitizer`

1. **Files Created / Modified**
   - `services/worker/app/redaction/docx_forensic.py` — Forensic DOCX inspector & sanitizer using `defusedxml` + hardened `lxml` (`resolve_entities=False`, `no_network=True`, `load_dtd=False`), enforcing zip-bomb/traversal/XXE/depth guards, accepting `w:ins`/`w:moveTo`, physically excising `w:del`/`w:delText`/`w:moveFrom`/`*PrChange`/hidden text runs (`w:vanish`/`w:webHidden`/`w:specVanish`) and all `w:rsid*`/`w:trackRevisions` history, stripping `word/comments*.xml`, `docProps/core.xml`, `docProps/custom.xml`, `docProps/thumbnail.*`, headers/footers/footnotes/endnotes/embedded OLE/ActiveX/macros/`customXml/*` with OPC `.rels` & `[Content_Types].xml` cleanup, and applying formatting-preserving text redactions in reverse offset order.
   - `services/worker/app/redaction/xlsx_csv_forensic.py` — Forensic XLSX/CSV inspector & sanitizer using `openpyxl` + `defusedxml`, enforcing zip-bomb/traversal/XXE/depth guards, inspecting & dropping `hidden`/`veryHidden` worksheets (with clean visible fallback sheet if all sheets are hidden), clearing workbook & worksheet `definedNames`, scrubbing comments/workbook properties/`docProps/core.xml`/`docProps/custom.xml`/embeddings/macros/external links/`customXml/*`, applying reverse-offset cell redactions, and escaping OWASP CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, plus whitespace/newline smuggling) while stripping NUL bytes.
   - `docs/handoffs/w1-ooxml-sanitizer.md` — This specialist handoff report.

2. **Features Implemented**
   - **Pre-flight OOXML Security Guards (`ZipSafetyLimits`)**: Shared `read_and_validate_ooxml_archive` enforces `<= 1,000` zip entries, `<= 250 MB` uncompressed size, `<= 100.0:1` compression ratio, path-traversal rejection, `defusedxml` XXE/DTD blocking, and iterative `<= 64` XML nesting depth enforcement.
   - **Forensic DOCX Sanitizer (`ForensicDocxSanitizer`, `inspect_docx_bytes`, `inspect_docx`, `sanitize_docx`)**:
     - Inspects and reports `w:ins`, `w:del`, `w:rsid*`, `w:vanish`/`w:webHidden`, comments, core/custom properties, headers/footers, footnotes/endnotes, embedded OLE objects, macros/ActiveX, and `customXml`.
     - Physically excises `w:del`, `w:delText`, `w:moveFrom`, `*PrChange`, `w:vanish`/`w:webHidden`/`w:specVanish` hidden runs, comment/footnote/endnote/header/footer/OLE references, and all `w:rsid*` attributes + `word/settings.xml` `<w:rsids>`/`<w:trackRevisions>`.
     - Unwraps `w:ins` and `w:moveTo` bottom-up to accept insertions in exact document order.
     - Strips forbidden OPC parts and cleans `_rels/.rels`, `word/_rels/*.rels`, and `[Content_Types].xml` overrides plus scrubs `Company`/`Manager`/`Template`/`HyperlinkBase` in `docProps/app.xml` so `python-docx` and OOXML readers reopen cleanly.
     - Linearizes accepted text into character-offset `<w:t>`/`<w:tab>`/`<w:br>` nodes and applies explicit offset spans or literal targets in **reverse offset order** while preserving `<w:rPr>` formatting across single-run and multi-run spans.
     - Integrates with `services/worker/app/redaction/models.py` (`ForensicRedactionError`, `ForensicVerificationError`, `VerificationReport`, `RedactionOutput`) and `PostExportVerifier` (`DOC_REDACTION_VERIFICATION_FAILED` fail-closed).
   - **Forensic XLSX/CSV Sanitizer (`ForensicXlsxCsvSanitizer`, `inspect_xlsx_bytes`, `inspect_xlsx`, `sanitize_xlsx`, `sanitize_csv`, `escape_csv_cell`)**:
     - Inspects and drops `hidden` and `veryHidden` sheets, clears workbook-level and worksheet-level `definedNames`, clears all cell comments, replaces `wb.properties` with empty epoch-stamped `DocumentProperties` prior to post-save OPC zip scrub (`docProps/core.xml`, `docProps/custom.xml`, `docProps/thumbnail.*`, `xl/comments*.xml`, `xl/threadedComments/*`, `xl/persons/*`, `xl/embeddings/*`, `xl/revisions/*`, `xl/activex/*`, `xl/vbaProject.bin`, `xl/externalLinks/*`, `customXml/*`, plus `docProps/app.xml` scrub).
     - Applies reverse-offset text/cell redactions across visible cells and CSV cells.
     - Escapes OWASP CSV formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) and leading whitespace/newline formula smuggling (`'`), strips NUL bytes (`\x00`) and UTF-8 BOM, and verifies zero unescaped formulas or residual redacted targets fail-closed.

3. **Tests Executed**
   - `ruff` & `mypy` & scratch verification pytest (integrating live `PostExportVerifier` from `services/worker/app/redaction/verifier.py`):
     ```powershell
     $env:PYTHONPATH="c:\Users\prati\Downloads\cleargate\services\worker"; & "services\worker\.venv\Scripts\python.exe" -m pytest "C:\Users\prati\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py" -v; $p=$LASTEXITCODE; & "services\worker\.venv\Scripts\python.exe" -m ruff check services\worker\app\redaction\docx_forensic.py services\worker\app\redaction\xlsx_csv_forensic.py; $r=$LASTEXITCODE; & "services\worker\.venv\Scripts\python.exe" -m mypy services\worker\app\redaction\docx_forensic.py services\worker\app\redaction\xlsx_csv_forensic.py; $m=$LASTEXITCODE; Write-Host "pytest=$p ruff=$r mypy=$m"
     ```
   - Worker-scoped security tests (`test_license_and_forbidden_imports.py` and `test_zip_bomb_xxe.py`):
     ```powershell
     $env:PYTHONPATH="c:\Users\prati\Downloads\cleargate\services\worker"; & "services\worker\.venv\Scripts\python.exe" -m pytest tests\security\test_license_and_forbidden_imports.py tests\security\test_zip_bomb_xxe.py -v
     ```

4. **Actual Test Output (Verbatim)**
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 5 items

   ..\..\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py::test_docx_forensic_sanitization_and_post_export_verifier PASSED [ 20%]
   ..\..\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py::test_docx_security_guards_xxe_depth_traversal_zipbomb PASSED [ 40%]
   ..\..\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py::test_xlsx_forensic_sanitization_and_post_export_verifier PASSED [ 60%]
   ..\..\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py::test_csv_owasp_formula_escaping_and_redaction PASSED [ 80%]
   ..\..\.gemini\antigravity\brain\51a75f0c-f5b6-4eaf-99e9-9a3028bab669\scratch\test_ooxml_sanitizers.py::test_xlsx_security_guards_xxe_zipbomb PASSED [100%]

   ============================== 5 passed in 3.10s ==============================
   All checks passed!
   Success: no issues found in 2 source files
   pytest=0 ruff=0 mypy=0
   ```
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 13 items

   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_packages_in_manifests PASSED [  7%]
   tests/security/test_license_and_forbidden_imports.py::test_no_forbidden_imports_or_pickle_deserialization_in_source PASSED [ 15%]
   tests/security/test_license_and_forbidden_imports.py::test_two_boundary_import_isolation PASSED [ 23%]
   tests/security/test_license_and_forbidden_imports.py::test_web_studio_csp_and_no_vite_secrets PASSED [ 30%]
   tests/security/test_license_and_forbidden_imports.py::test_dockerfiles_have_no_forbidden_packages_and_non_root_user PASSED [ 38%]
   tests/security/test_license_and_forbidden_imports.py::test_ast_scanner_catches_obfuscated_forbidden_imports PASSED [ 46%]
   tests/security/test_zip_bomb_xxe.py::test_worker_extractor_guards_enforce_hard_limits_in_source PASSED [ 53%]
   tests/security/test_zip_bomb_xxe.py::test_zip_bomb_compression_ratio_rejected PASSED [ 61%]
   tests/security/test_zip_bomb_xxe.py::test_zip_entry_count_limit_rejected PASSED [ 69%]
   tests/security/test_zip_bomb_xxe.py::test_zip_path_traversal_rejected PASSED [ 76%]
   tests/security/test_zip_bomb_xxe.py::test_xxe_and_billion_laughs_blocked PASSED [ 84%]
   tests/security/test_zip_bomb_xxe.py::test_xml_nesting_depth_over_64_rejected PASSED [ 92%]
   tests/security/test_zip_bomb_xxe.py::test_magic_byte_spoofing_rejected PASSED [100%]

   ============================= 13 passed in 7.48s ==============================
   ```

5. **Known Limitations / TODOs**
   - `docx_forensic.py` linearizes and redacts `word/document.xml` body paragraphs, tables, and SDTs; charts (`word/charts/*.xml`), embedded SmartArt/diagrams (`word/diagrams/*`), and DrawingML textboxes inside `w:txbxContent` should be checked or flattened in Wave 2 if diagrams/textboxes are in scope. (Note: `w:txbxContent` inside `w:p` is traversed by `body.iter(f"{_W}p")`, so nested paragraphs in textboxes are covered if using `w:p`/`w:t`.)
   - `xlsx_csv_forensic.py` defaults `drop_hidden_rows_cols=False` to avoid altering layout formatting columns unless explicitly requested, while still inspecting and reporting `xlsx_hidden_rows` and `xlsx_hidden_columns`.

6. **Security Concerns / Audit Notes**
   - Zero forbidden packages (`PyMuPDF`/`fitz`, `LiteLLM`, `llm-guard`) and zero raw PII in logs (verified via `caplog` assertions and `test_license_and_forbidden_imports.py`).
   - `openpyxl.Workbook.save()` emits a fresh `docProps/core.xml` even when `wb.properties` is cleared and crashes with `AttributeError` if `created`/`modified` are `None`; `xlsx_csv_forensic.py` mitigates both by assigning epoch-stamped empty `DocumentProperties` pre-save and physically stripping `docProps/core.xml` + `docProps/custom.xml` (and cleaning `.rels` / `[Content_Types].xml`) post-save.
   - Note that `tests/security/test_zero_pii_logs.py` could not be collected inside `services/worker/.venv` because it imports `apps/api` (`fastapi`); it should be executed in `apps/api/.venv` during Wave 1 integration.

7. **Integration Requirements**
   - Depends on `services/worker/app/redaction/models.py` (`ForensicRedactionError`, `ForensicVerificationError`, `VerificationReport`, `RedactionOutput`).
   - Verified end-to-end against `services/worker/app/redaction/verifier.py` (`PostExportVerifier`).
   - Lead Orchestrator / `@qa-golden-tests` can import `ForensicDocxSanitizer`, `sanitize_docx`, `ForensicXlsxCsvSanitizer`, `sanitize_xlsx`, `sanitize_csv`, and `escape_csv_cell` directly from `app.redaction.docx_forensic` and `app.redaction.xlsx_csv_forensic`.
