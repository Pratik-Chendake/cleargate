---
trigger: glob
globs:
  - "services/worker/**"
  - "tests/worker/**"
  - "tests/benchmarks/**"
description: Enforce zero-egress worker isolation, banned package blocks, 300-DPI forensic PDF/OOXML redaction, and fail-closed post-export verification in doc-worker.
---

# Forensic Redaction & Worker Isolation Rules (`doc-worker`)

1. **Forbidden Packages & Supply-Chain Hard Blocks**
   - NEVER import or install `PyMuPDF` (`fitz`, AGPL-3.0), `LiteLLM`, or archived `llm-guard`.
   - NEVER load raw `.pkl` or `.pt` pickle model weights. Load only SHA-pinned ONNX or safetensors models from the local offline `MODEL_DIR` with zero runtime network downloads.
   - Enforce safe XML parsing (`defusedxml` + `lxml`) and zip-bomb pre-flight limits (`<=100:1` compression ratio, `<=250 MB` uncompressed, `<=1,000` entries, `<=64` XML depth).

2. **Zero-Egress Sandbox Boundary**
   - `services/worker` MUST operate without database credentials, KMS keys, or external LLM/AI API keys (`--network=none --read-only --cap-drop=ALL` with RAM `tmpfs`).
   - Ephemeral workspace files MUST be scrubbed/cleaned on job completion or TTL expiry.

3. **Forensic PDF Redaction (No Overlay Boxes)**
   - NEVER draw black rectangles over live PDF text streams.
   - Touched pages MUST be rasterized at 300 DPI (`pypdfium2` + `Pillow`) with redaction burn-in (`+2pt` padding) and rebuilt into a fresh `pikepdf.Pdf.new()` object tree eliminating `%%EOF` incremental update history.
   - Strip `/Info`, XMP (`xmpMM:History`), `/Annots`, `/Outlines`, `/AcroForm`, `/EmbeddedFiles`, `/OCProperties`, `/JavaScript`, `/AA`, and `/OpenAction`.

4. **Forensic OOXML & CSV Sanitization**
   - **DOCX:** Use `defusedxml` + `lxml` to accept `w:ins`, physically excise `w:del`/`w:delText`/`w:rsid*`, strip `word/comments.xml`, `docProps/core.xml`, `docProps/custom.xml`, headers/footers/footnotes/embedded OLE objects, and apply text redactions in reverse offset order.
   - **XLSX/CSV:** Inspect and drop/scrub `hidden` and `veryHidden` sheets, defined names, comments, and workbook properties; escape CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP.

5. **Indian PII & Fail-Closed Post-Export Verification**
   - Validate Aadhaar with Verhoeff D5 checksum and mask as `XXXX XXXX 1234`. Suppress 12-digit UTR look-alikes using context classification.
   - Every export MUST pass `PostExportVerifier` (native text extraction, `pikepdf` structural/XMP/script/`%%EOF` inspection, OOXML XML residual grep, and fresh OCR over redacted coordinates). Any residual match MUST fail closed with `DOC_REDACTION_VERIFICATION_FAILED`.
