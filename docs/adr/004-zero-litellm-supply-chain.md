# ADR 004: Zero-LiteLLM & Pin-Verified Supply Chain

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Scope:** ML model execution, dependency hygiene, container sandboxing, and AI gateway policy across `apps/api` (`privacy-core`) and `services/worker` (`doc-worker`).

---

## Context

Document-privacy infrastructure processes highly sensitive PII (Aadhaar, PAN, GSTIN, financial statements, legal privilege docs). Recent Python AI ecosystem incidents—such as supply-chain compromises, unsafe pickle deserialization (`.pkl` / `.pt` arbitrary code execution), archived unmaintained guardrails (`llm-guard`), opaque mega-proxies (`LiteLLM`) with wide transitive dependency trees and unexpected outbound telemetry/network behavior, and runtime Hugging Face downloads—create unacceptable security, auditability, and zero-egress compliance risks.

Furthermore, the Document-First MVP performs 100% local deterministic + CPU ONNX PII detection and forensic redaction with **zero external LLM calls**.

## Decision

1. **Zero External LLMs in Document-First MVP:**
   - All MVP PII detection, classification, redaction, and verification run locally on CPU using deterministic Tier-0 validators and offline ONNX models inside the zero-egress `doc-worker` sandbox. No document text is sent to external LLM providers.
2. **Hard Ban on `LiteLLM` and Archived `llm-guard`:**
   - `LiteLLM` and `llm-guard` MUST NEVER be installed, imported, or listed in `pyproject.toml` across any service.
   - Enforced via CI static/dependency checks (`.github/workflows/ci.yml`) and `tests/security/test_license_and_forbidden_imports.py`.
   - If/when Wave 2+ Safe-AI Gateway routing (`gateway_requests`, `provider_connections`) is activated, `privacy-core` will use lean, direct, typed `httpx` adapters for specific providers with explicit India-resident/DPA controls—never `LiteLLM`.
3. **Zero Pickle Deserialization (`.pkl` / `.pt` Ban):**
   - Runtime loading of `.pkl`, `.pickle`, or `.pt` PyTorch pickle checkpoints is strictly forbidden.
   - ML models (Chitragupta / GLiNER-PII-base INT8/UINT8 and RapidOCR) MUST use **ONNX (`.onnx`)** or **`safetensors`**, exported offline by `scripts/export_onnx_models.py` and verified against pinned **SHA-256 checksums** before execution.
4. **Offline-Only `MODEL_DIR` inside Zero-Egress `doc-worker`:**
   - `doc-worker` runs in gVisor `runsc` with `--network=none`, `--read-only`, `--cap-drop=ALL`, and non-root UID `10001`.
   - Runtime Hugging Face Hub / remote model downloads are disabled; `onnxruntime` loads only pre-baked, SHA-verified artifacts from local read-only `MODEL_DIR`.
5. **Continuous Supply-Chain Verification:**
   - CI enforces `ruff`, `mypy`, `gitleaks` secret scanning, and `pip-audit` + license/import guardrails banning `PyMuPDF` (`fitz`), `LiteLLM`, `llm-guard`, and AGPL dependencies.

## Consequences

### Positive
- **Eliminates Deserialization & Proxy RCE Surface:** No `pickle.load` code execution vectors and no bloated third-party LLM proxy middleware in the trusted control plane.
- **Deterministic Offline Execution:** Zero-egress `--network=none` worker behavior is provable at the kernel/gVisor level because models are locally SHA-pinned and never phone home.
- **Auditable Dependencies:** Minimal, predictable dependency graph in `apps/api/pyproject.toml` and `services/worker/pyproject.toml`.

### Negative / Mitigations
- **Upfront Model Export Discipline:** Engineers cannot point `doc-worker` directly at an arbitrary Hugging Face repo ID at runtime; models must be converted/quantized to INT8/UINT8 ONNX and SHA-pinned via `scripts/export_onnx_models.py`. This adds a one-time build step but guarantees reproducibility and sub-15s/60s p95 latency on CPU.
- **Future Multi-Provider AI Gateway Code:** Direct `httpx` adapters for Wave 2+ require maintaining thin per-provider request/response schemas (~100 LOC each) rather than delegating to a third-party abstraction, which is a deliberate trade-off for security and inspectability.

## Alternatives Considered

- **Using `LiteLLM` for Future Gateway Routing:** Rejected due to massive transitive dependency footprint, supply-chain risk, and unnecessary complexity when thin typed `httpx` adapters suffice.
- **Using `llm-guard` for PII Scanning:** Rejected because `llm-guard` is archived/unmaintained and pulls heavy PyTorch/Hugging Face runtime dependencies incompatible with our lean Indian Tier-0 + Verhoeff + ONNX pipeline.
- **Loading PyTorch `.pt` Checkpoints Directly:** Rejected due to `pickle` arbitrary code execution risks and larger CPU memory footprint compared to quantized ONNX Runtime sessions.
