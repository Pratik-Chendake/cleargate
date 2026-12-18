---
name: run-golden-benchmark
description: >-
  Generate the 100% synthetic Indian PII golden corpus and run the doc-worker
  accuracy, false-positive rate (FPR), and forensic verification benchmarks.
  Use when validating PII detection, OCR, or sanitization changes.
---

# Run Synthetic Golden Corpus Benchmark

Run this workflow to validate detection recall, span F1, negative-control false-positive rate, and forensic redaction integrity on 100% synthetic documents.

## Safety & Supply-Chain Pre-Check

- Confirm `services/worker` (`doc-worker`) has **zero** imports or installs of `PyMuPDF` (`fitz`), `LiteLLM`, or `llm-guard`, and loads no `.pkl`/`.pt` weights.
- Confirm all fixtures in `scripts/generate_golden_corpus.py` and `fixtures/synthetic/` use 100% synthetic data (zero real PII).

## Steps

1. **Generate the Deterministic Synthetic Corpus**
   Generate the 100-document spike corpus (or `--count 300` for the full golden corpus) across the 6 archetypes (digital & degraded WhatsApp-style GST invoices with planted 12-digit UTR look-alikes, Verhoeff-valid synthetic e-Aadhaar/PAN packets, multi-column CVs, tracked-change/JS documents, hidden-sheet XLSX/CSV formula-injection files, and 25% zero-PII negative controls):
   ```powershell
   cd services\worker
   uv run python ..\..\scripts\generate_golden_corpus.py --count 100
   ```

2. **Run Worker Unit & Benchmark Tests**
   ```powershell
   cd services\worker
   uv run pytest ..\..\tests\worker ..\..\tests\benchmarks -v
   ```

3. **Evaluate Acceptance Gates**
   Verify the benchmark report meets all target metrics:
   - **Tier-0 deterministic recall:** Validated across Verhoeff D5 Aadhaar, PAN, GSTIN, IFSC, UPI VPA, Indian mobile, Luhn cards, email/IP/secrets.
   - **Negative-control FPR:** `< 3%` false positives across clean documents and 12-digit UTR look-alikes.
   - **Post-export verification:** Every redacted artifact passes `PostExportVerifier` with zero residual matches (`DOC_REDACTION_VERIFICATION_FAILED` only on intentional negative tests).

4. **Run Optional Latency / Load Checks**
   When tuning `services/worker/app/perf/runtime_config.py`, run the `pytest-benchmark` targets (`<=15s` p95 digital, `<=60s` p95 scanned, `<2ms/page` Tier-0):
   ```powershell
   cd services\worker
   uv run pytest ..\..\tests\benchmarks --benchmark-only
   ```
