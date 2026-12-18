# ADR 002: Non-AGPL PDF & OOXML Forensic Pipeline

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Scope:** Document extraction, OCR rasterization, forensic PDF/DOCX/XLSX/CSV/TXT redaction, and post-export verification inside `services/worker` (`doc-worker`) and browser inspection inside `apps/web` (`web-studio`).

---

## Context

Commercial B2B SaaS distribution and future enterprise licensing prohibit copyleft viral obligations from **AGPL-3.0** libraries (`PyMuPDF` / `fitz`), which require either disclosing the full server-side source code or purchasing costly commercial OEM licenses. At the same time, standard PDF "redaction" tools that draw black vector rectangles over live PDF text objects leave underlying text, fonts, `/Info`, XMP revision history, incremental `%%EOF` updates, annotations, and JavaScript actions intact—resulting in catastrophic data leaks.

Similarly, naive OOXML (`DOCX`/`XLSX`) processing can trigger XXE/billion-laughs XML attacks, miss tracked changes (`w:ins`, `w:del`, `w:rsid*`), leak `comments.xml`/`core.xml`/`custom.xml`/OLE objects, retain `hidden`/`veryHidden` spreadsheets, or leave CSV spreadsheet formula injection payloads (`=`, `+`, `-`, `@`, `\t`, `\r`) intact.

## Decision

1. **Hard Ban on `PyMuPDF` (`fitz`):**
   - `PyMuPDF` / `fitz` (AGPL-3.0) MUST NEVER be installed, imported, or referenced in `privacy-core`, `doc-worker`, tests, or Docker images. Enforced automatically by CI license/import checks and `tests/security/test_license_and_forbidden_imports.py`.
2. **Permissive / Weak-Copyleft PDF & Graphics Stack (`doc-worker`):**
   - **`pypdfium2` (Apache-2.0 / BSD-3-Clause):** High-fidelity page rendering (300-DPI rasterization) and native text/coordinate inspection.
   - **`pdfplumber` (MIT):** Layout-aware native text extraction with normalized `[0.0–1.0]` bounding boxes.
   - **`pikepdf` (MPL-2.0):** Structural PDF manipulation and fresh `pikepdf.Pdf.new()` object-tree rebuilds.
   - **`Pillow` (HPND/MIT-like) + `ReportLab` (BSD):** Image safety guards, bitmap burn-in (`#000000` blackout or UIDAI `XXXX XXXX 1234` label rendering), compression tuning, and PDF certificate generation.
3. **Forensic PDF Destruction Mandate:**
   - NEVER draw vector black boxes over live PDF text.
   - Touched pages MUST undergo **300-DPI bitmap raster burn-in** (`+2pt` bounding-box padding; optional paranoid all-page rasterization) followed by a fresh `pikepdf.Pdf.new()` rebuild that eliminates `%%EOF` incremental update history and strips `/Info`, XMP (`xmpMM:History`), `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, and `/OpenAction`.
4. **Hardened OOXML & CSV Stack (`doc-worker`):**
   - **`defusedxml` (PSF) + `lxml` (BSD-3-Clause) + `python-docx` (MIT) + `openpyxl` (MIT):** Pre-flight zip-bomb and XML depth guards (`<=100:1` ratio, `<=250 MB` uncompressed, `<=1,000` entries, `<=64` XML depth).
   - **DOCX:** Accept `w:ins`, physically excise `w:del`/`w:delText`/`w:rsid*` revision metadata, strip `word/comments.xml`, `docProps/core.xml`, `docProps/custom.xml`, headers/footers/footnotes/embedded OLE objects, and apply reverse-offset text redactions.
   - **XLSX / CSV:** Drop/scrub `hidden` and `veryHidden` sheets, defined names, cell comments, and workbook properties; escape CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP.
5. **Fail-Closed Post-Export Verification:**
   - `PostExportVerifier` re-opens every exported artifact from scratch using independent extraction (`pypdfium2`/`pdfplumber`/`pdftotext` if available), `pikepdf` structural/XMP/script/`%%EOF` checks, OOXML XML grep, and fresh OCR over redacted coordinates. Any residual match raises `ForensicVerificationError` (`DOC_REDACTION_VERIFICATION_FAILED`) and discards the output.

## Consequences

### Positive
- **Clean IP & Licensing:** 100% permissive or file-level weak-copyleft (`MPL-2.0` `pikepdf` used unmodified via public Python API) with zero AGPL-3.0 exposure.
- **True Forensic Sanitization:** Destroyed text cannot be copy-pasted, un-layered, or recovered from incremental `%%EOF` PDF revisions, OOXML `w:del` tags, or hidden Excel sheets.
- **Fail-Closed Guarantee:** Export is mathematically blocked if any verification pass detects leaked text or residual metadata.

### Negative / Mitigations
- **Larger Output Size on Rasterized Pages:** 300-DPI bitmap burn-in increases PDF size compared to vector text. Mitigated by selective page rasterization (only touched pages unless `paranoid_rasterize_all_pages=true`) and compression selection (JPEG/Flate vs PNG/CCITT) in `services/worker/app/perf/runtime_config.py`.
- **Two-Library Coordination:** Combining `pdfplumber`/`pypdfium2` coordinates with `Pillow` pixel coordinates requires strict normalized `[0.0–1.0]` coordinate conversions and affine deskew inversion in `services/worker/app/ocr/`.

## Alternatives Considered

- **`PyMuPDF` (`fitz`):** Rejected immediately due to AGPL-3.0 licensing incompatibility.
- **Vector PDF Redaction Overlays / Content-Stream Filtering:** Rejected because font subsetting, overlapping glyph runs, XObjects, and incremental PDF histories notoriously leak partial characters; 300-DPI rasterization + `Pdf.new()` rebuild eliminates the attack surface on touched pages.
- **Standard `xml.etree.ElementTree` without `defusedxml`:** Rejected due to entity expansion (Billion Laughs) and XXE risks on untrusted OOXML uploads.
