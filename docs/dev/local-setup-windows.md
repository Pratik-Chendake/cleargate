# Local Developer Setup — Windows 11

This guide covers setting up the Document Privacy & Safe-AI Workspace (`cleargate` internal codename) on Windows 11 using PowerShell 5.1, `uv` (Python 3.12), Node.js, and Docker Desktop (WSL 2 backend).

> For 16 GB RAM laptop hardware tuning, `.wslconfig` memory caps, and GPU/iGPU display routing (preserving discrete VRAM for local ONNX testing), see [docs/ops/windows-hardware-wsl-guide.md](../ops/windows-hardware-wsl-guide.md).

---

## 1. Prerequisites

Install the following tools via `winget` or their official installers:

| Tool | Version | Purpose | Install Command (PowerShell) |
| :--- | :--- | :--- | :--- |
| **Git for Windows** | Latest | VCS & Bash tools | `winget install Git.Git` |
| **`uv`** | Latest | Fast Python 3.12 env & lock manager | `winget install astral-sh.uv` |
| **Node.js (LTS)** | 20.x or 22.x | `apps/web` (`web-studio`) build & Vitest | `winget install OpenJS.NodeJS.LTS` |
| **Docker Desktop** | Latest (WSL 2) | Local `postgres`, `minio`, `api`, `worker` stack | `winget install Docker.DockerDesktop` |
| **Tesseract OCR** *(optional)* | 5.x | Only needed if running OCR locally outside Docker | `winget install UB-Mannheim.TesseractOCR` |

Verify installations in a fresh PowerShell window:

```powershell
git --version
uv --version
node --version
npm --version
docker --version
```

Pin Python 3.12 via `uv`:

```powershell
uv python install 3.12
```

---

## 2. WSL 2 & Memory Budget (16 GB RAM Hosts)

Docker Desktop's WSL 2 backend (`vmmemWSL`) can grow unbounded on 16 GB Windows hosts unless capped. Create or update `%UserProfile%\.wslconfig` before launching the Docker stack:

```ini
[wsl2]
memory=6GB
processors=8
swap=2GB
```

Apply changes by restarting WSL:

```powershell
wsl --shutdown
```

Then start Docker Desktop and confirm the total stack memory stays under 3 GB (`postgres:16-alpine`, `minio`, `api`, `worker`). See [docs/ops/windows-hardware-wsl-guide.md](../ops/windows-hardware-wsl-guide.md) for detailed iGPU/dGPU and disk-compaction steps.

---

## 3. Windows PowerShell 5.1 Caveats

Windows PowerShell 5.1 (the default `powershell.exe`) differs from Bash and PowerShell 7+:

- **No `&&` or `||` chaining:** Use `;` and check `$LASTEXITCODE` / `$?`:
  ```powershell
  uv run pytest tests/worker; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  ```
- **Line endings (CRLF vs LF):** Ensure Git does not corrupt Linux container scripts or YAML contracts:
  ```powershell
  git config core.autocrlf input
  ```
- **Long path support:** Enable Win32 long paths if deep `node_modules` or `.venv` paths fail:
  ```powershell
  # Run in elevated PowerShell if needed
  Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1
  ```

---

## 4. Python Async Event Loop Policy (`psycopg` on Windows)

`apps/api` (`privacy-core`) uses SQLAlchemy 2 async with `psycopg` (`>=3.2.0`). On Windows, `ProactorEventLoop` (the default since Python 3.8) is incompatible with `psycopg`'s async socket notifications and raises `Psycopg: ProactorEventLoop is not supported`.

Ensure any local Windows entry point or test runner sets `WindowsSelectorEventLoopPolicy` before creating an async engine/loop (already handled in `apps/api/app/db/`):

```python
import asyncio
import sys

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
```

---

## 5. Setting Up Each Workspace Boundary

### A. Frontend (`apps/web` — `web-studio`)

Runs the Phase 0 browser-only Hidden-Leak Inspector and 3-pane Review Workspace without requiring Python or Docker:

```powershell
cd apps\web
npm install
npm run dev
```

Run checks:

```powershell
cd apps\web
npm run typecheck
npm run lint
npm run test
```

### B. Zero-Egress Worker (`services/worker` — `doc-worker`)

```powershell
cd services\worker
uv venv --python 3.12
uv sync --extra dev
```

Verify no forbidden AGPL/supply-chain packages (`PyMuPDF`/`fitz`, `LiteLLM`, `llm-guard`) are present and run worker tests:

```powershell
cd services\worker
uv run pytest ..\..\tests\worker -v
```

### C. Control Plane API (`apps/api` — `privacy-core`)

```powershell
cd apps\api
uv venv --python 3.12
uv sync --extra dev
```

Run API and negative security tests:

```powershell
cd apps\api
uv run pytest ..\..\tests\api ..\..\tests\security -v
```

---

## 6. Running the Local Docker Stack

From the repository root:

```powershell
docker compose up -d postgres minio api worker
```

Run Alembic migrations (via `app_migrator`; runtime queries use `app_runtime` with `NOBYPASSRLS`):

```powershell
docker compose exec api alembic upgrade head
```

Inspect logs and health:

```powershell
docker compose ps
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/healthz"
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/readyz"
```

---

## 7. Troubleshooting on Windows

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `ProactorEventLoop` error in `apps/api` tests | `psycopg` async driver on Windows | Confirm `WindowsSelectorEventLoopPolicy` is applied in `apps/api/app/db/` or pytest `conftest.py`. |
| `vmmemWSL` consumes >8 GB RAM | Uncapped WSL 2 VM | Set `memory=6GB` in `%UserProfile%\.wslconfig` and run `wsl --shutdown`. |
| Port `5432`, `9000`, `8000`, or `5173` in use | Local Postgres/service conflict | Stop conflicting Windows Postgres service (`Stop-Service postgresql*`) or override host port mappings locally. |
| Worker `ImportError: fitz` or `litellm` | Forbidden package in environment | Remove immediately (`uv pip uninstall pymupdf litellm llm-guard`); these are hard-blocked by [AGENTS.md](../../AGENTS.md) and `.agents/hooks.json`. |
| RapidOCR / Tesseract binary not found locally | Missing native OCR binary outside Docker | Run via `docker compose` or install Tesseract 5 and add `C:\Program Files\Tesseract-OCR` to `PATH`. |
