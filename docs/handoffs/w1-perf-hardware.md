# Specialist Handoff — `w1-perf-hardware`

1. **Files Created / Modified**
   - `docs/ops/windows-hardware-wsl-guide.md` — Windows 11 16 GB RAM `.wslconfig` (`memory=6GB`, `processors=8`, `swap=2GB`), AMD Radeon 780M iGPU display routing to preserve NVIDIA RTX 3050 6 GB VRAM, disk/VHDX hygiene, `uv` Python 3.12 setup, and worker runtime env reference.
   - `services/worker/app/perf/__init__.py` — Public exports for worker performance & resource guard primitives.
   - `services/worker/app/perf/runtime_config.py` — CPU thread pinning (`detect_cgroup_cpu_limit`, `compute_cpu_thread_config`, `apply_cpu_thread_pinning`), thread-safe warm ONNX singleton session pool (`OnnxSessionPool`, `get_onnx_session_pool`, SHA-256 verification, `.pkl`/`.pt`/remote URI rejection), 300-DPI image compression selector (`classify_pil_image`, `select_300dpi_compression`, `encode_300dpi_image`, `compute_300dpi_dimensions`, `estimate_raster_bytes`), and fail-closed worker memory budget guards (`MemoryBudgetGuard`, `MemoryBudgetExceededError`).
   - `tests/load/conftest.py` — Adds `services/worker` to `sys.path` and provides a fallback statistical `benchmark` fixture when `pytest-benchmark` is absent on the host interpreter.
   - `tests/load/test_runtime_config.py` — Unit tests for thread pinning, ONNX SHA-256 & forbidden-format guards, warm singleton concurrency, 300-DPI compression selection/encoding (CCITT G4 / Flate PNG / JPEG 4:4:4 vs 4:2:0), and RSS/pixel memory budget guards.
   - `tests/load/test_perf_benchmarks.py` — Benchmark harness targeting Tier-0 Indian PII scanning (`< 2.0 ms/page` p95), 300-DPI A4 raster compression within digital/scanned SLAs, and warm ONNX pool lookup.
   - `tests/load/k6_workspace.js` — k6 E2E load script implementing `contracts/openapi.yaml` upload → finalize → entities → sanitize → poll flows with `digital_e2e_ms p(95)<=15000` and `scanned_e2e_ms p(95)<=60000` thresholds.
   - `docs/handoffs/w1-perf-hardware.md` — This specialist handoff report.

2. **Features Implemented**
   - **Windows 11 / WSL2 / GPU Operations Guide (`docs/ops/windows-hardware-wsl-guide.md`):** Documented exact `.wslconfig` (`memory=6GB`, `processors=8`, `swap=2GB`, `autoMemoryReclaim=gradual`, `sparseVhd=true`) keeping Docker Compose under `<3 GB` RAM inside a 16 GB host; Windows Graphics & NVIDIA Control Panel iGPU routing to AMD Radeon 780M so RTX 3050 6 GB VRAM stays >5.7 GB free; OneDrive exclusion, `UV_CACHE_DIR`/`MODEL_DIR` hygiene, `Optimize-VHD`/`diskpart` compaction, and `uv` Python 3.12 workflow.
   - **Warm ONNX Singleton Session Pool & CPU Pinning (`services/worker/app/perf/runtime_config.py`):** Cgroup v2/v1 CPU quota detection with capped `intra_op_num_threads` (`<=4` default) and `inter_op_num_threads=1` plus `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`/`MKL_NUM_THREADS`/`NUMEXPR_NUM_THREADS` pinning. Thread-safe `OnnxSessionPool` enforcing `MODEL_DIR` confinement, `.onnx`-only extension allowlist (blocking `.pkl`/`.pickle`/`.pt`/`.pth`/`.ckpt`/`.joblib`/`.bin` and `http/https/hf/s3` URIs), streaming SHA-256 verification, and `CPUExecutionProvider` sequential execution.
   - **300-DPI Image Compression Selector:** Deterministic `select_300dpi_compression` + Pillow classifier/encoder choosing `CCITTFaxDecode` (`CCITT_G4`) for 1-bit bi-level text, `FlateDecode` (`FLATE_GRAY` / `PNG_FLATE`) for crisp grayscale/low-palette or archival lossless pages, and `DCTDecode` (`JPEG_DCT`, quality 85, `4:4:4` chroma when redaction boxes are present) for photographic color scans.
   - **Worker Memory Budget Guards:** `MemoryBudgetGuard` reads Linux `/proc/self/statm` + cgroup v2/v1 limits or Windows `GetProcessMemoryInfo`, triggers `gc.collect()` + optional pool eviction at the 75% soft watermark, and fails closed with `MemoryBudgetExceededError` above `min(WORKER_MAX_RSS_MB, cgroup_limit * 0.90)` or when single-page (`40 MP`) / batch (`200 MP`) raster pixels exceed limits.
   - **Load & Benchmark Suite (`tests/load/`):** k6 script targeting `<=15s` digital p95 and `<=60s` scanned p95 over `contracts/openapi.yaml` endpoints; pytest benchmark suite verifying Tier-0 Indian PII scanning `< 2.0 ms/page` p95 (measured `0.4169 ms` p95 across 200 synthetic pages).

3. **Tests Executed**
   - `python -m pytest tests/load -v`
   - `python -c "import sys; sys.path.insert(0, 'tests/load'); sys.path.insert(0, 'services/worker'); import test_perf_benchmarks as b, time, math; txt = b._build_synthetic_page_text(); ts = []; [ts.append((lambda t0=time.perf_counter(): (b._tier0_scan_page(txt), (time.perf_counter()-t0)*1000.0)[1])()) for _ in range(200)]; ts.sort(); print(f'Tier-0 200-page p50={ts[99]:.4f}ms p95={ts[189]:.4f}ms max={ts[-1]:.4f}ms')"`
   - `Get-Content tests/load/k6_workspace.js -Raw | node --input-type=module --check`
   - `python -c "from pathlib import Path; s = Path('services/worker/app/perf/runtime_config.py').read_text(); bad = [k for k in ('import fitz', 'from fitz', 'pymupdf', 'litellm', 'llm_guard', 'import pickle', 'import torch') if k in s.lower()]; assert not bad, bad; print('Forbidden import check PASSED')"`

4. **Actual Test Output (Verbatim)**
   ```text
   ============================= test session starts =============================
   platform win32 -- Python 3.14.8, pytest-8.4.2, pluggy-1.7.0 -- C:\Users\prati\AppData\Local\Programs\Python\Python314\python.exe
   cachedir: .pytest_cache
   rootdir: C:\Users\prati\Downloads\cleargate
   plugins: anyio-4.15.1
   collecting ... collected 9 items

   tests/load/test_perf_benchmarks.py::test_benchmark_tier0_scan_under_2ms_per_page PASSED [ 11%]
   tests/load/test_perf_benchmarks.py::test_benchmark_300dpi_burn_in_compression PASSED [ 22%]
   tests/load/test_perf_benchmarks.py::test_benchmark_onnx_pool_warm_lookup PASSED [ 33%]
   tests/load/test_runtime_config.py::test_cpu_thread_pinning_caps_and_applies_env PASSED [ 44%]
   tests/load/test_runtime_config.py::test_onnx_pool_rejects_pickle_pt_and_remote_uris PASSED [ 55%]
   tests/load/test_runtime_config.py::test_onnx_pool_verifies_sha256_and_caches_warm_singleton PASSED [ 66%]
   tests/load/test_runtime_config.py::test_300dpi_compression_selector_matrix PASSED [ 77%]
   tests/load/test_runtime_config.py::test_classify_and_encode_300dpi_pillow_images PASSED [ 88%]
   tests/load/test_runtime_config.py::test_memory_budget_guard_soft_gc_and_fail_closed PASSED [100%]

   ============================== 9 passed in 1.41s ==============================
   ```
   ```text
   Tier-0 200-page p50=0.2605ms p95=0.4169ms max=0.4924ms
   ```
   ```text
   k6_workspace.js ESM syntax check PASSED
   ```
   ```text
   Forbidden import check PASSED
   ```

5. **Known Limitations / TODOs**
   - Host environment had Python 3.14.8 without `uv`, `pytest-benchmark`, `onnxruntime`, or `k6` binaries installed; `test_runtime_config.py` / `test_perf_benchmarks.py` exercised `OnnxSessionPool` via a deterministic `session_factory` and Pillow 300-DPI encoding directly, and `k6_workspace.js` was ESM syntax-checked with Node v24.20.0 rather than executed against a live API/worker stack.
   - `test_benchmark_tier0_scan_under_2ms_per_page` currently benchmarks a clean-room Tier-0 regex + Verhoeff D5 kernel (`0.4169 ms` p95). Once Wave 1 merges `@pii-detection` (`services/worker/app/detection/`) and `@pdf-sanitizer` (`services/worker/app/redaction/pdf_forensic.py`), add integration benchmarks wired directly to those modules inside `uv` Python 3.12.

6. **Security Concerns / Audit Notes**
   - `OnnxSessionPool.verify_model_artifact` strictly enforces offline `MODEL_DIR` containment, rejects remote URIs (`http://`, `https://`, `hf://`, `s3://`), blocks `.pkl`/`.pt`/`.pth`/`.ckpt`/`.joblib`/`.bin`, and fails closed on missing or mismatched 64-hex SHA-256 digests.
   - `MemoryBudgetGuard` emits zero raw PII in exceptions or `MemorySnapshot`/`StageTelemetry` records.
   - Synthetic test identifiers (`999999990019`, `AAACP1234F`, `27AAACP1234F1Z5`, `+919800000001`, `synth-billing@example.invalid`) are 100% synthetic.

7. **Integration Requirements**
   - `@pii-detection` (`services/worker/app/detection/`) should obtain ONNX sessions via `get_onnx_session_pool().get_session(OnnxModelSpec(...))` and call `apply_cpu_thread_pinning()` on worker startup.
   - `@pdf-sanitizer` (`services/worker/app/redaction/pdf_forensic.py`) can call `compute_300dpi_dimensions`, `classify_pil_image`, `select_300dpi_compression`, `encode_300dpi_image`, and `MemoryBudgetGuard.check_raster_allocation` / `check_rss` before 300-DPI bitmap raster burn-in.
   - Lead Orchestrator: execute `cd services/worker && uv sync --extra dev && uv run pytest ../../tests/load -v` in Python 3.12 + `k6 run tests/load/k6_workspace.js` once API + worker Docker services are up.
