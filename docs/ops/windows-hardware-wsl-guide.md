# Windows 11 Hardware, WSL2 & `uv` Python 3.12 Operations Guide

**Target Workstation Profile:** Windows 11 (16 GB DDR5/DDR4 System RAM) + AMD Ryzen APU with Radeon 780M iGPU + NVIDIA GeForce RTX 3050 (6 GB VRAM)  
**Target Stack:** `privacy-core` (`apps/api`), `doc-worker` (`services/worker`), `web-studio` (`apps/web`), Docker Compose (`postgres:16-alpine`, `minio`, `api`, `worker`, optional `clamav`).

---

## 1. Memory Budget & `.wslconfig` (`memory=6GB`, `processors=8`, `swap=2GB`)

On a **16 GB RAM** Windows host, leaving WSL2 uncapped (default: 50% RAM = 8 GB, plus unconstrained page-cache growth) starves the Windows desktop, IDE, Vite dev server, and browser PDF.js canvases, causing swap thrashing.

Create or update `%UserProfile%\.wslconfig` (`C:\Users\<username>\.wslconfig`):

```ini
[wsl2]
memory=6GB
processors=8
swap=2GB
localhostForwarding=true
autoMemoryReclaim=gradual
sparseVhd=true

[experimental]
# Optional on Windows 11 23H2+ for seamless localhost/VPN routing:
# networkingMode=mirrored
```

Apply changes from PowerShell (Administrator not required):

```powershell
wsl --shutdown
wsl --status
```

### Host RAM Allocation Envelope (16 GB Total)

| Subsystem | Target Allocation | Notes |
| --- | --- | --- |
| Windows 11 OS + DWM + Defender | ~4.5 GB | Baseline host footprint |
| IDE + Browser (`web-studio` / `pdfjs-dist`) | ~3.0–4.0 GB | Uses Radeon 780M shared graphics sparingly |
| WSL2 VM (`memory=6GB` hard ceiling) | <= 6.0 GB | Hosts Docker Engine + local stack (`<3.0 GB` Compose budget) |
| **Docker Compose Stack (inside WSL2)** | **~2.3–2.9 GB** | `postgres:16-alpine` (~256 MB), `minio` (~256 MB), `api` (~384 MB), `worker` (~1.2–1.5 GB), `clamav` optional (~1.1 GB only with `--profile av`) |
| Safety Headroom | ~1.5–2.5 GB | Prevents Windows pagefile stalls during 300-DPI bursts |

> [!IMPORTANT]
> The `doc-worker` container enforces `WORKER_MAX_RSS_MB=1536` (soft GC watermark at 75% = 1152 MB) via `services/worker/app/perf/runtime_config.py`. Never start the optional `--profile av` ClamAV container simultaneously with heavy multi-worker load tests on a 6 GB WSL2 cap unless `ConcurrentDatabaseReload no` is set.

---

## 2. Radeon 780M iGPU Display Routing (Preserve RTX 3050 6 GB VRAM)

By default on dual-GPU Windows laptops/desktops, browsers, Electron apps (VS Code), and Windows Desktop Window Manager (DWM) can allocate 1.2–2.2 GB of VRAM on the RTX 3050, leaving insufficient headroom on a **6 GB VRAM** card for local quantized model export/validation or CUDA-accelerated testing.

### Step A: Route Display & Desktop Apps to AMD Radeon 780M

1. Open **Windows Settings → System → Display → Graphics** (`ms-settings:display-advancedgraphics`).
2. Under **Default settings → Change default graphics settings**, ensure **Hardware-accelerated GPU scheduling** is left at your preference, and set **Power saving** (AMD Radeon 780M Graphics) as the preferred GPU for:
   - Web browsers (`chrome.exe`, `msedge.exe`, `firefox.exe`) rendering `web-studio` (`pdfjs-dist` canvases)
   - Code editors / terminals (`Code.exe`, `WindowsTerminal.exe`)
   - Office / productivity viewers
3. **NVIDIA Control Panel (`nvidia-settings` / `nvcplui.exe`)**:
   - **Manage 3D settings → Global Settings → Preferred graphics processor**: select **Integrated graphics** (Radeon 780M).
   - **Manage 3D settings → Program Settings**: add only explicit CUDA/ONNX-GPU test runners (`python.exe` inside dedicated evaluation scripts) to **High-performance NVIDIA processor** when running offline GPU benchmarks.

### Step B: Verify RTX 3050 VRAM Headroom

Run `nvidia-smi` in PowerShell:

```powershell
nvidia-smi --query-gpu=name,memory.total,memory.used,memory.free --format=csv,noheader
```

**Expected baseline when idle / coding:**
- `memory.used` <= `300 MiB`
- `memory.free` >= `5,700 MiB` out of `6,144 MiB`

> [!NOTE]
> The production `doc-worker` runs **CPU-only INT8/UINT8 ONNX** (`CPUExecutionProvider`) inside an ephemeral `--network=none --read-only --cap-drop=ALL` sandbox, so it uses **0 MB VRAM**. Keeping the RTX 3050 free is purely for local developer workflows (`scripts/export_onnx_models.py`, quantization checks, and Wave 2 evaluation).

---

## 3. Disk Hygiene & WSL2 VHDX Compaction

1. **Keep Workspace & Caches Out of OneDrive:**
   - Store the repository in a local non-synced directory (e.g., `C:\dev\cleargate` or `C:\Users\<user>\Downloads\cleargate`, never inside `OneDrive\`).
   - Exclude `.venv/`, `node_modules/`, `models/`, and `.pytest_cache/` from Windows Defender real-time scanning if builds slow down (via local IT/dev policy only).
2. **Pin Cache Directories Outside System Temp Bloat:**
   ```powershell
   setx UV_CACHE_DIR "C:\dev\.cache\uv"
   setx MODEL_DIR "C:\dev\cleargate-models"
   ```
3. **Periodic Docker & `uv` Pruning:**
   ```powershell
   docker system df
   docker builder prune --filter "until=168h" -f
   uv cache prune
   ```
4. **Compact WSL2 `ext4.vhdx` After Large Image Builds:**
   WSL2 virtual disks grow dynamically and do not automatically return freed blocks to Windows unless `sparseVhd=true` is active or compacted manually:
   ```powershell
   wsl --shutdown
   # Locate Docker Desktop / Ubuntu ext4.vhdx under %LocalAppData%\Docker\wsl\disk\docker_data.vhdx
   # Option 1 (Windows Pro/Enterprise with Hyper-V PowerShell module):
   Optimize-VHD -Path "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx" -Mode Full

   # Option 2 (Windows Home — diskpart):
   # diskpart -> select vdisk file="C:\Users\<user>\AppData\Local\Docker\wsl\disk\docker_data.vhdx" -> attach vdisk readonly -> compact vdisk -> detach vdisk
   ```

---

## 4. `uv` Python 3.12 Setup (Windows & WSL2)

Do **not** install `doc-worker` or `privacy-core` dependencies into the global Windows Python interpreter (e.g., Python 3.14). Both `apps/api/pyproject.toml` and `services/worker/pyproject.toml` target **Python 3.12** (`requires-python = ">=3.12,<3.13"`).

### Install `uv` & Python 3.12

```powershell
# Install uv (Windows PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
# Or via winget:
# winget install --id=astral-sh.uv -e

uv --version
uv python install 3.12
```

### Bootstrap `services/worker` (`doc-worker`)

```powershell
cd services/worker
uv venv --python 3.12 .venv
uv sync --extra dev
uv run pytest ../../tests/load -v
```

### Bootstrap `apps/api` (`privacy-core`)

```powershell
cd apps/api
uv venv --python 3.12 .venv
uv sync --extra dev
```

### Hard Architecture & Dependency Guards

- **FORBIDDEN PACKAGES:** Never `uv add` or `pip install` `PyMuPDF` (`fitz`, AGPL-3.0), `LiteLLM`, or archived `llm-guard` in any environment. Use `pikepdf` (MPL-2.0) + `pypdfium2` (Apache-2.0/BSD) + `pdfplumber` (MIT) + `Pillow` + `ReportLab` (BSD).
- **Model Weights:** Never load raw `.pkl` or `.pt` pickle files. Use SHA-256 verified `.onnx` / `.safetensors` artifacts under `MODEL_DIR` with zero runtime network downloads.
- **Windows Asyncio Event Loop (`apps/api`):** On Windows hosts running `psycopg` async outside Docker, `apps/api/app/db/` configures `WindowsSelectorEventLoopPolicy` automatically because `ProactorEventLoop` is incompatible with `psycopg` async sockets.

---

## 5. Worker Runtime Performance Tuning Reference

`services/worker/app/perf/runtime_config.py` reads the following environment variables (safe defaults apply when unset):

| Variable | Default | Purpose |
| --- | --- | --- |
| `MODEL_DIR` | `/app/models` (or `./models` locally) | Offline directory containing SHA-256 pinned `.onnx` files |
| `WORKER_ORT_INTRA_THREADS` | `min(cgroup_cpus, 4)` | ONNX Runtime intra-op thread count (`OMP_NUM_THREADS`) |
| `WORKER_ORT_INTER_THREADS` | `1` | ONNX Runtime inter-op thread count (prevents thread oversubscription) |
| `WORKER_MAX_RSS_MB` | `1536` | Hard per-worker RSS ceiling before fail-closed `MemoryBudgetExceededError` |
| `WORKER_SOFT_RSS_RATIO` | `0.75` | Triggers `gc.collect()` and ONNX arena shrink at 75% RSS budget |
| `WORKER_MAX_PAGE_PIXELS` | `40000000` | Caps per-page raster bitmap allocation (40 MP ceiling) |
| `WORKER_RASTER_DPI` | `300` | Forensic PDF raster burn-in DPI (`300` DPI mandatory minimum) |

### Target SLAs (`tests/load/`)

| Workload | Target p95 Latency | Measured By |
| --- | --- | --- |
| Tier-0 deterministic Indian PII scan | `< 2.0 ms / page` | `tests/load/test_perf_benchmarks.py` |
| Born-digital document sanitize (E2E) | `<= 15 s p95` | `tests/load/k6_workspace.js` (`digital_pipeline`) |
| Scanned / OCR document sanitize (E2E) | `<= 60 s p95` | `tests/load/k6_workspace.js` (`scanned_pipeline`) |
