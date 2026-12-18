# Specialist Handoff — `w1-pii-detection`

1. **Files Created / Modified**
   - `services/worker/app/detection/__init__.py` — Public package exports for Tier-0 validators, ONNX NER wrapper, and detection contracts.
   - `services/worker/app/detection/models.py` — Canonical `EntityType` / `DocCategory` enums, ephemeral `RawDetectionMatch` (with PII-redacted `__repr__`), and shared contract re-exports (`BBoxNormalized`, `TextSpan`, `NormalizedDocument`, `DetectedEntityCandidate`, `RedactionAction`, `SpanSource`) from `app.schemas.contracts`.
   - `services/worker/app/detection/tier0_validators.py` — Deterministic Tier-0 validators and `Tier0Detector`: Verhoeff D5 Aadhaar (`2-9` start + `XXXX XXXX 1234` UIDAI masking), PAN (`P/C/H/F/A/T/B/L/J/G` 4th-char taxpayer code), GSTIN (state code + PAN + `Z` + mod-36 check digit), IFSC, UPI VPA (NPCI PSP handle list + non-dot domain check), Indian mobile (`+91`/`0`/10-digit + `phonenumbers` + 1:1 Devanagari digit normalization), credit/debit card (IIN prefix + Luhn), Email, IPv4/IPv6, API keys, and base64url-JSON-validated JWTs, plus `mask_entity_value` and `compute_value_hmac`.
   - `services/worker/app/detection/onnx_ner.py` — `ONNXDetector` protocol, `NullONNXDetector`, `LocalONNXNERDetector` (CPU-only `onnxruntime.InferenceSession` supporting Chitragupta BIO token classification and GLiNER-PII-base span scoring in INT8/UINT8), offline `MODEL_DIR` SHA-256 `manifest.json` verification (`verify_model_dir`), and hard-block against `.pkl`/`.pt`/`.pth`/`.ckpt`/`.pickle`/`.joblib`/`.bin` weight files.
   - `services/worker/app/classifier/__init__.py` — Public package exports for document category classification, context scoring, overlap resolution, and `DetectionPipeline`.
   - `services/worker/app/classifier/doc_category.py` — Deterministic weighted keyword/structural classifier for `KYC_IDENTITY`, `GST_INVOICE`, `RESUME_CV`, `LEGAL_CONTRACT`, `FINANCIAL_STATEMENT`, and `GENERAL_DOCUMENT`.
   - `services/worker/app/classifier/context_scorer.py` — Proximity label boosting, 12-digit UTR/RRN/NEFT/RTGS/invoice look-alike suppression for `AADHAAR`, alpha-only `IFSC` and unknown-handle `UPI_VPA` context gating, and software-version IPv4 suppression.
   - `services/worker/app/classifier/overlap_resolver.py` — Per-page greedy interval overlap resolution prioritizing checksum-verified Tier-0 validators (`GSTIN` mod-36, `AADHAAR` Verhoeff, `CREDIT_CARD` Luhn, `JWT`) over regex Tier-0 and ONNX ML spans.
   - `services/worker/app/classifier/pipeline.py` — `DetectionPipeline` orchestrating Tier-0 + offline `ONNXDetector` + `classify_document_category` + `score_and_filter_matches` + `resolve_overlaps` + `TextSpan`-interpolated `BBoxNormalized` geometry + OCR `<0.80` `requires_human_attention` propagation + zero-PII `DetectedEntityCandidate` emission.
   - `scripts/export_onnx_models.py` — Build-time CLI script for safetensors-only ONNX export (`opset 17`, INT8/UINT8 dynamic quantization), pinned 40-char commit SHA validation, `manifest.json` SHA-256 pin generation, and `--verify-only` offline verification.
   - `docs/handoffs/w1-pii-detection.md` — This specialist handoff report.

2. **Features Implemented**
   - **Tier-0 Deterministic Indian & Global Validators**:
     - **Aadhaar**: 12 digits starting `2-9` (compact, spaced, hyphenated, or Devanagari digits), Verhoeff dihedral D5 checksum, all-same-digit rejection, UIDAI `XXXX XXXX 1234` masking, default `MASK_LAST4` action (never `PSEUDONYMIZE`).
     - **PAN**: Uppercase regex with strict 4th-character taxpayer status code validation (`P/C/H/F/A/T/B/L/J/G`).
     - **GSTIN**: Valid Indian GST state/UT codes (`01`–`38`, `97`, `99`), embedded PAN validation, literal `Z` 14th char, and mod-36 check digit verification.
     - **IFSC, UPI VPA, Indian Mobile**: 11-char RBI IFSC validation; NPCI UPI VPA matching without `.tld` email collision; Indian mobile validation with `+91`/`91`/`0`/bare 10-digit (`6-9`), optional `phonenumbers` verification, and 1:1 Devanagari (`०-९`) normalization preserving exact character offsets.
     - **Payment, Network & Secrets**: Card IIN prefix + Luhn checksum; Email; IPv4/IPv6 via `ipaddress` (filtering `v1.2.3.4` version strings and `HH:MM:SS` timestamps); API key prefix patterns (OpenAI, AWS, GCP, GitHub, Stripe, Razorpay, Slack, Anthropic); JWT base64url JSON header+payload validation.
   - **Offline ONNX NER Wrapper & Model Export**:
     - `ONNXDetector` runtime-checkable protocol with `LocalONNXNERDetector` enforcing `HF_HUB_OFFLINE=1` / `TRANSFORMERS_OFFLINE=1`, zero runtime network calls, SHA-256 `manifest.json` verification, and `.pkl`/`.pt`/`.bin` rejection.
     - Pure-NumPy `decode_bio_spans` (Chitragupta) and `decode_gliner_spans` (GLiNER-PII-base) decoders plus sliding-window chunking.
     - `scripts/export_onnx_models.py` supporting `--list-models`, `--verify-only`, `--quantization {int8,uint8}`, and safetensors-only build-time ONNX export.
   - **Context Classifier & Zero-PII Pipeline**:
     - Document category classification across all 6 MVP archetypes.
     - Tight same-line right-window (`24` chars) + left-window (`72` chars) proximity scoring so adjacent lines/fields do not bleed labels; suppresses 12-digit Verhoeff-valid UTR/NEFT/RTGS/invoice numbers when labeled as banking/invoice references without an Aadhaar label.
     - Greedy per-page overlap resolution ensuring `GSTIN` beats embedded `PAN` and checksum Tier-0 beats ONNX spans.
     - Outputs `DetectedEntityCandidate` records matching `contracts/worker_schemas.json` (`masked_preview` + keyed SHA-256 `value_hmac`, zero raw PII).

3. **Tests Executed**
   - `$env:PYTHONPATH="services/worker"; services\worker\.venv\Scripts\python.exe -m pytest -v "C:\Users\prati\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py"` (13 synthetic verification tests covering Tier-0 validators, Devanagari offset preservation, BIO/GLiNER ONNX decoders, `manifest.json` SHA-256 tamper & `.pkl` rejection, `export_onnx_models.py --list-models` & safetensors guards, 6-category classification, UTR suppression, greedy overlap resolution, `app.schemas.contracts` span geometry + OCR `<0.80` attention propagation, and zero-PII/forbidden-import checks; note test file kept in conversation scratch dir so `tests/worker/**` owned by `@qa-golden-tests` was not modified).
   - `services\worker\.venv\Scripts\python.exe -m ruff check services/worker/app/detection services/worker/app/classifier scripts/export_onnx_models.py`
   - `$env:MYPYPATH="services/worker"; services\worker\.venv\Scripts\python.exe -m mypy --ignore-missing-imports services/worker/app/detection services/worker/app/classifier scripts/export_onnx_models.py`

4. **Actual Test Output (Verbatim)**
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.12.16, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\prati\Downloads\cleargate\services\worker\.venv\Scripts\python.exe
   cachedir: .pytest_cache
   benchmark: 5.3.1 (defaults: timer=time.perf_counter disable_gc=False min_rounds=5 min_time=0.000005 max_time=1.0 calibration_precision=10 warmup=False warmup_iterations=100000)
   rootdir: C:\Users\prati
   plugins: benchmark-5.3.1
   collecting ... collected 13 items

   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_aadhaar_verhoeff_and_devanagari_and_mask PASSED [  7%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_pan_all_taxpayer_codes_and_negative_controls PASSED [ 15%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_gstin_mod36_and_state_codes PASSED [ 23%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_ifsc_upi_mobile_card_email_ip_keys_jwt PASSED [ 30%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_devanagari_offset_preservation PASSED [ 38%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_onnx_decoders_and_protocol PASSED [ 46%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_model_dir_integrity_and_mock_session PASSED [ 53%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_export_script_cli_and_safetensors_guards PASSED [ 61%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_doc_category_classification_all_categories PASSED [ 69%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_utr_lookalike_suppression_and_aadhaar_retention PASSED [ 76%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_overlap_resolution_prioritizes_gstin_checksum_over_pan_and_onnx PASSED [ 84%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_shared_contracts_span_mapping_and_low_conf_ocr_attention PASSED [ 92%]
   ..\..\.gemini\antigravity\brain\b9de7c2b-0f72-419c-a688-83817b38dfba\scratch\test_pii_detection.py::test_zero_raw_pii_in_repr_and_no_forbidden_imports PASSED [100%]

   ============================= 13 passed in 1.64s ==============================
   ```

   ```text
   All checks passed!
   ```

   ```text
   Success: no issues found in 10 source files
   ```

5. **Known Limitations / TODOs**
   - Live quantized ONNX weights for Chitragupta and GLiNER-PII-base are not bundled in the repository; `LocalONNXNERDetector` was verified using a mock `InferenceSession`, `verify_model_dir` SHA-256 verification on synthetic ONNX files, and pure-NumPy BIO/GLiNER decoders. Real exported weights must be generated on a build host via `scripts/export_onnx_models.py` with pinned commit SHAs and mounted into `MODEL_DIR`.
   - `export_from_local_safetensors` uses build-host `torch`/`transformers`/`onnxruntime.quantization` (not installed in the runtime worker `.venv` by design); Wave 2 CI/image-build should run export in an isolated builder stage and verify via `--verify-only` in the runtime image.
   - `LocalONNXNERDetector` uses `tokenizers.Tokenizer.from_file` when `tokenizers` is present and falls back to `_SimpleWordpieceFallbackTokenizer` otherwise; ensure `tokenizers` is present in the image if subword offsets are required for Chitragupta/GLiNER.

6. **Security Concerns / Audit Notes**
   - **Zero Forbidden Packages**: Confirmed zero references to `PyMuPDF`/`fitz`, `LiteLLM`, or `llm-guard` across all owned files.
   - **Zero Pickle Weights**: `verify_model_dir` and `assert_safetensors_only` fail closed if `.pkl`, `.pt`, `.pth`, `.ckpt`, `.pickle`, `.joblib`, or `.bin` files appear in `MODEL_DIR` or `--source-dir`, and block path traversal in `manifest.json`.
   - **Zero Raw PII Leakage**: `DetectedEntityCandidate` and `DetectionPipelineResult` store only `masked_preview` and SHA-256 `value_hmac`; `RawDetectionMatch.__repr__` omits `raw_value`/`canonical_value`. When `hmac_key` is omitted, `DetectionPipeline` uses an ephemeral `os.urandom(32)` key per instance (zero hardcoded HMAC secrets).
   - **Aadhaar Invariants**: `AADHAAR` defaults to `MASK_LAST4` (`XXXX XXXX 1234`) and `_FORBIDDEN_PSEUDONYM_TYPES` blocks `PSEUDONYMIZE` overrides for `AADHAAR`, `API_KEY`, `JWT`, and `CREDIT_CARD`.

7. **Integration Requirements**
   - **Control Plane / Worker Orchestrator**: Pass per-job `hmac_key` (ephemeral or org-scoped from KMS-backed session) and `DetectionPolicyConfig` (`aadhaar_mode`, `action_overrides`) into `DetectionPipeline`, then convert `DetectedEntityCandidate` items to `RedactionDecision` instructions after human review/policy resolution.
   - **Performance / Pool (`app/perf/runtime_config.py`)**: Wire `CpuThreadConfig` thread counts into `LocalONNXNERDetector(intra_op_threads=..., inter_op_threads=...)` or wrap the ONNX session pool during Wave 2 integration.
   - **QA Golden Corpus (`@qa-golden-tests`)**: Run `tests/worker/` and `tests/benchmarks/` golden accuracy/FPR benchmarks against `DetectionPipeline` to validate `<3%` negative-control FPR and Tier-0 `<2ms/page` latency across the 100/300-doc corpus.
