# Specialist Handoff — `w1-qa-golden-tests`

1. **Files Created / Modified**
   - `scripts/generate_golden_corpus.py` — Deterministic 100% synthetic Indian PII & safe-control golden corpus generator (configurable `--count` supporting 100-doc spike and 300-doc golden corpus, `--seed`, `--neg-ratio`, byte-for-byte deterministic PDF/DOCX/XLSX/CSV/TXT/JPEG writers, Verhoeff D5 Aadhaar, mod-36 GSTIN, Luhn test cards, simulated WhatsApp `q=45` tilted/blurred JPEG & scanned PDFs, planted Verhoeff-invalid 12-digit UTR look-alikes, tracked-changes/commented DOCX, JS/XMP/OCG/Annot-embedded PDFs, hidden/veryHidden-sheet XLSX, and OWASP formula-injection CSVs).
   - `fixtures/synthetic/spike_100/manifest.json` & `fixtures/synthetic/spike_100/files/doc_0001..doc_0100.*` — Generated 100-doc spike corpus (15 `gst_invoice`, 15 `kyc_packet`, 15 `multi_column_cv`, 15 `hidden_leak_doc`, 15 `tabular_risk`, 25 `negative_control`).
   - `tests/benchmarks/evaluate_corpus.py` — Accuracy, Span F1, Negative-Control FPR, UTR suppression, hidden-layer detection rate, zero-PII leak check, and latency evaluator (`--skip-ocr` or full RapidOCR mode).
   - `tests/benchmarks/test_accuracy_and_fpr.py` — Pytest benchmark gate enforcing `>=98%` digital Tier-0 recall, `>=95%` span F1, `<3%` negative-control FPR, `0` UTR look-alike FPs, `100%` hidden-layer detection, and `0` raw PII leaks.
   - `tests/worker/conftest.py` — Worker test path configuration.
   - `tests/worker/test_golden_generator.py` — Tests 100-doc spike manifest/SHA-256/checksum integrity, byte-for-byte determinism, and configurable 300-doc corpus distribution (`75/300` negative controls).
   - `tests/worker/test_worker_contracts_and_detection.py` — Validates Pydantic v2 worker models against `contracts/worker_schemas.json` (`additionalProperties: false`, bounds, enums) and Tier-0 Verhoeff/PAN/GSTIN/Devanagari/UTR suppression & `AADHAAR` `PSEUDONYMIZE` block.
   - `tests/worker/test_extractors_and_redaction_forensic.py` — Tests `ExtractorRegistry`, `PdfForensicSanitizer` + `PostExportVerifier` (including pikepdf `/JavaScript`/`/OpenAction`/`/AA`/`/Annots`/`/Outlines`/`/OCProperties`/`/Info`/XMP strip & single `%%EOF`), `ForensicDocxSanitizer`, `ForensicXlsxCsvSanitizer`, and `TxtForensicRedactor`.
   - `tests/api/conftest.py` — FastAPI `TestClient` + auth/org/MFA helper fixtures.
   - `tests/api/test_health_and_openapi_contract.py` — Tests `/healthz`, `/readyz` (`200` and `503` RFC 9457 `ErrorEnvelope`), `X-Request-ID`, and full `contracts/openapi.yaml` route/method parity.
   - `tests/api/test_documents_policies_audit_flow.py` — Tests policy creation/Aadhaar-pseudonymize rejection, upload init + `Idempotency-Key` replay, dev-bridge PUT, finalize, extraction callback, entity listing, manual boxes, sanitize enqueue, audit events, billing usage, and hard delete.
   - `tests/api/test_core_pagination_and_storage.py` — Tests keyset cursor pagination, policy precedence (`BLOCK > REQUIRE_APPROVAL > REDACT > MASK_LAST4 > PSEUDONYMIZE > ALLOW`), ReDoS regex rejection, `/{org_id}/...` storage prefix isolation, magic-byte validation, and audit hash-chain verification.
   - `tests/e2e/conftest.py` — E2E path configuration.
   - `tests/e2e/test_e2e_synthetic_pipeline.py` — End-to-end zero-leak tests across all 6 archetypes with live RapidOCR `PostExportVerifier` plus cross-boundary `doc-worker` + `privacy-core` API dev-bridge handshake (`upload -> finalize -> detect -> sanitize -> certificate SHA-256 download -> hard delete`).
   - `docs/handoffs/w1-qa-golden-tests.md` — This handoff report.

2. **Features Implemented**
   - 100% synthetic, zero-real-PII, byte-for-byte deterministic corpus generator producing both the 100-doc spike (`fixtures/synthetic/spike_100/`) and configurable 300-doc golden corpus across all 6 required archetypes with exact 25% zero-PII negative controls.
   - Benchmark evaluator (`tests/benchmarks/evaluate_corpus.py`) measuring digital + OCR Tier-0 recall, precision, span F1, negative-control FPR (`0.0% < 3%`), 12-digit UTR look-alike suppression (`0` FPs), hidden-layer detection (`100%`), zero-PII candidate hygiene, and Tier-0 per-doc latency.
   - Comprehensive pytest suites covering worker schemas/detectors/forensic sanitizers (`tests/worker/`), FastAPI control-plane & OpenAPI contract parity (`tests/api/`), and full end-to-end pipeline + dev-bridge handshake (`tests/e2e/`).

3. **Tests Executed**
   - `services\worker\.venv\Scripts\python.exe tests/benchmarks/evaluate_corpus.py --corpus fixtures/synthetic/spike_100 --skip-ocr`
   - `services\worker\.venv\Scripts\python.exe tests/benchmarks/evaluate_corpus.py --corpus fixtures/synthetic/spike_100`
   - `services\worker\.venv\Scripts\python.exe -m ruff check scripts/generate_golden_corpus.py tests/worker tests/benchmarks tests/e2e`
   - `apps\api\.venv\Scripts\python.exe -m ruff check tests/api`
   - `apps\api\.venv\Scripts\python.exe -m pytest tests/api -v`
   - `services\worker\.venv\Scripts\python.exe -m pytest tests/worker tests/benchmarks -v` (inside `tests/worker tests/benchmarks tests/e2e` run prior to 2-line `tests/e2e` fix)
   - `services\worker\.venv\Scripts\python.exe -m pytest tests/e2e -v`

4. **Actual Test Output (Verbatim)**
   - **Full 100-doc Spike Benchmark (Digital + Live RapidOCR)**:
     ```text
     {
       "corpus_name": "spike_100",
       "total_docs": 100,
       "evaluated_docs": 100,
       "ocr_enabled": true,
       "digital_docs": 81,
       "scanned_docs": 19,
       "negative_control_docs": 25,
       "tp": 457,
       "fp": 1,
       "fn": 14,
       "tier0_recall": 0.9703,
       "precision": 0.9978,
       "span_f1": 0.9839,
       "digital_recall": 1.0,
       "digital_precision": 1.0,
       "digital_f1": 1.0,
       "ocr_recall": 0.8761,
       "ocr_precision": 0.99,
       "ocr_f1": 0.9296,
       "negative_control_fp_docs": 0,
       "negative_control_fp_entities": 0,
       "negative_control_fpr": 0.0,
       "utr_lookalike_fp": 0,
       "hidden_layer_docs_expected": 30,
       "hidden_layer_docs_detected": 30,
       "hidden_layer_detection_rate": 1.0,
       "zero_pii_candidate_leaks": 0,
       "tier0_mean_ms_per_doc": 1.5516,
       "tier0_p95_ms_per_doc": 2.7447
     }
     ```
   - **Ruff Lint**:
     ```text
     All checks passed!
     All checks passed!
     ```
   - **`tests/api/` (`apps/api/.venv`)**:
     ```text
     tests/api/test_core_pagination_and_storage.py::test_keyset_pagination_roundtrip_and_invalid_cursor PASSED [ 12%]
     tests/api/test_core_pagination_and_storage.py::test_policy_precedence_and_redos_validator PASSED [ 25%]
     tests/api/test_core_pagination_and_storage.py::test_storage_org_prefix_isolation_and_magic_bytes PASSED [ 37%]
     tests/api/test_core_pagination_and_storage.py::test_audit_hash_chain_integrity PASSED [ 50%]
     tests/api/test_documents_policies_audit_flow.py::test_document_upload_finalize_review_sanitize_audit_and_delete PASSED [ 62%]
     tests/api/test_health_and_openapi_contract.py::test_healthz_and_readyz_and_request_id PASSED [ 75%]
     tests/api/test_health_and_openapi_contract.py::test_readyz_503_rfc9457_error_envelope PASSED [ 87%]
     tests/api/test_health_and_openapi_contract.py::test_all_openapi_contract_paths_are_mounted PASSED [100%]

     ======================== 8 passed, 1 warning in 1.58s =========================
     ```
   - **`tests/worker/` + `tests/benchmarks/` (`services/worker/.venv`)**:
     ```text
     tests/worker/test_extractors_and_redaction_forensic.py::test_pdf_js_hidden_sanitization_and_fail_closed_verification PASSED [  8%]
     tests/worker/test_extractors_and_redaction_forensic.py::test_docx_tracked_changes_comments_and_redactions PASSED [ 16%]
     tests/worker/test_extractors_and_redaction_forensic.py::test_xlsx_hidden_sheets_and_csv_owasp_escaping PASSED [ 25%]
     tests/worker/test_extractors_and_redaction_forensic.py::test_txt_redactor_deterministic_masking PASSED [ 33%]
     tests/worker/test_golden_generator.py::test_spike_100_manifest_exists_and_matches_hashes PASSED [ 41%]
     tests/worker/test_golden_generator.py::test_generator_is_byte_for_byte_deterministic PASSED [ 50%]
     tests/worker/test_golden_generator.py::test_configurable_300_doc_corpus_distribution PASSED [ 58%]
     tests/worker/test_worker_contracts_and_detection.py::test_worker_pydantic_models_match_frozen_json_schema PASSED [ 66%]
     tests/worker/test_worker_contracts_and_detection.py::test_tier0_verhoeff_gstin_pan_and_utr_suppression PASSED [ 75%]
     tests/benchmarks/test_accuracy_and_fpr.py::test_spike_100_digital_tier0_accuracy_and_fpr PASSED [ 83%]
     ```
   - **`tests/e2e/` (`services/worker/.venv`)**:
     ```text
     tests/e2e/test_e2e_synthetic_pipeline.py::test_e2e_worker_zero_leak_across_all_archetypes PASSED [ 50%]
     tests/e2e/test_e2e_synthetic_pipeline.py::test_e2e_control_plane_and_worker_bridge_handshake PASSED [100%]

     ======================== 2 passed in 185.35s (0:03:05) ========================
     ```

5. **Known Limitations / TODOs**
   - `tests/benchmarks/test_accuracy_and_fpr.py` runs `with_ocr=False` in the fast pytest suite (~2s) while full 100-doc OCR evaluation (`87.61%` OCR recall / `98.39%` overall F1 across 19 `q=45`/`q=50` tilted/blurred scans + 81 digital docs) runs via `tests/benchmarks/evaluate_corpus.py`. Wave 2 OCR tuning (contrast/sharpening or Tesseract fallback on `q=45` small fonts) can raise `ocr_recall` from `87.61%` toward `>=95%`.
   - ONNX NER (`PERSON_NAME`, `ORGANIZATION`, `ADDRESS`) is not benchmarked here pending exported INT8 ONNX model artifacts in `MODEL_DIR` (`NullONNXDetector` is active in Tier-0 spike).

6. **Security Concerns / Audit Notes**
   - Zero real PII or real credentials exist anywhere in `scripts/generate_golden_corpus.py`, `fixtures/synthetic/spike_100/`, or `tests/**`; zero forbidden imports (`PyMuPDF`/`fitz`, `LiteLLM`, `llm-guard`).
   - **Integration defect observed for Wave 2 (`@pdf-sanitizer` / `@leak-verifier`):** `PdfForensicSanitizer.sanitize()` invokes `post_verifier(dst_path, active_decisions)` without passing `redacted_targets`. When `PdfSanitizeOptions(burn_labels=True)` is used alongside `PostExportVerifier(require_ocr_for_redactions=True)`, RapidOCR over the cropped blackout+label box can slightly misread burned white labels (e.g., `[REDACTED-GSTIN]`) or pick up padded border text, causing `PostExportVerifier`'s blind fallback to raise `pdf_ocr_unexpected_text_in_blackout`. With `burn_labels=False` or explicit `redacted_targets`, live RapidOCR `PostExportVerifier` passes `100%` (`residual_matches=0`).

7. **Integration Requirements**
   - `tests/worker`, `tests/benchmarks`, and `tests/e2e` execute under `services/worker/.venv` (Python 3.12.16); `tests/api` executes under `apps/api/.venv` (Python 3.12.16). Both `.venv` directories were left untouched.
   - Generate the full 300-doc golden corpus on demand with: `services/worker/.venv/Scripts/python.exe scripts/generate_golden_corpus.py --count 300 --seed 20261218 --out fixtures/synthetic/golden_300`.
