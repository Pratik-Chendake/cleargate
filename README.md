# Document Privacy & Safe-AI Workspace (`cleargate`)

> **Internal Codename Notice:** `cleargate` is the internal workspace codename only. Use neutral package scopes (`privacy-core`, `doc-worker`, `web-studio`) in code and keep public brand titles decoupled pending IP India Nice Class 9 & 42 trademark clearance.

An India-resident, clean-room document privacy, PII detection, and forensic redaction workspace for PDF, DOCX, XLSX, CSV, TXT, and scanned document images.

---

## Architecture at a Glance

The workspace enforces a strict **two-boundary security design** and **zero raw PII persistence**:

| Boundary | Package | Stack | Security & Isolation Invariants |
| :--- | :--- | :--- | :--- |
| **Control Plane** (`apps/api`) | `privacy-core` | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, Procrastinate, `structlog` | Owns auth (Argon2id + TOTP MFA + rotated JWT/cookies), RBAC, KMS envelope encryption, RLS tenancy, hash-chained zero-PII audit logs, and quotas. **NEVER** imports C/C++ document parsers. |
| **Zero-Egress Worker** (`services/worker`) | `doc-worker` | Python 3.12, `pikepdf`, `pypdfium2`, `pdfplumber`, `Pillow`, `ReportLab`, `python-docx`, `openpyxl`, `defusedxml`, `lxml`, `onnxruntime`, `rapidocr-onnxruntime` | Runs in an ephemeral sandbox (`--network=none`, `--read-only`, `--cap-drop=ALL`, RAM `tmpfs`). **ZERO** database, KMS, or external AI API credentials. |
| **Web Studio** (`apps/web`) | `web-studio` | React 19, Vite 6, TypeScript, Tailwind CSS v4, `pdfjs-dist`, `jszip` | Static SPA with strict CSP (`no-eval`) and zero secrets in `VITE_*`. Hosts the 100% client-side Phase 0 Hidden-Leak Inspector and the 3-pane Review Workspace. |
| **Frozen Contracts** (`contracts/`) | — | `openapi.yaml`, `worker_schemas.json` | Single source of truth owned by the Lead Orchestrator. Specialists treat contracts as read-only. |

### Non-Negotiable Security & Licensing Rules

- **Forbidden Packages (Hard Block):** Never import or install `PyMuPDF` (`fitz`, AGPL-3.0), `LiteLLM`, or archived `llm-guard`. Never load raw `.pkl`/`.pt` pickle weights (use SHA-pinned ONNX / safetensors only). Enforcement is backed by `.agents/hooks.json` and CI checks.
- **Forensic Redaction (Never Overlay Boxes):** Touched PDF pages undergo 300-DPI bitmap raster burn-in (`pypdfium2` + `Pillow`), a fresh `pikepdf.Pdf.new()` object-tree rebuild, full metadata/XMP/annotation/form/JavaScript stripping, and fail-closed post-export verification (`DOC_REDACTION_VERIFICATION_FAILED`). DOCX sanitization (`defusedxml` + `lxml`) accepts `w:ins`, physically excises `w:del`/`w:delText`/`w:rsid*`, and strips comments, core/custom properties, headers/footers, and OLE objects.
- **Aadhaar & Multi-Tenancy:** Aadhaar numbers are validated with the Verhoeff D5 checksum, masked as `XXXX XXXX 1234`, and forbidden from `pseudonym_mappings`. Every tenant table enforces `organization_id UUID NOT NULL` leading indexes, `ENABLE + FORCE ROW LEVEL SECURITY`, `app_runtime` (`NOBYPASSRLS`), and transaction-local `set_config('app.current_org_id', :org_id, true)`.
- **Zero Real PII:** Use 100% synthetic test documents and fake credentials. Never log or persist raw PII in stdout, `detected_entities`, `document_processing_jobs`, or `audit_events`.
- **India Data Residency:** Primary deployment targets are DigitalOcean Bangalore (`blr1`) and AWS Mumbai (`ap-south-1`).

---

## Quickstart 1 — Phase 0 Client-Side Hidden-Leak Inspector (`apps/web`)

The Phase 0 Hidden-Leak Inspector runs **100% in the browser** using `pdfjs-dist` and `jszip` with zero file uploads—detecting hidden PDF metadata (`/Info`, XMP, annotations/links, JavaScript, invisible text), DOCX tracked changes (`w:ins`/`w:del`), comments, and properties, plus XLSX hidden/veryHidden sheets and CSV formula-injection prefixes.

**Prerequisites:** Node.js 20 LTS (or 22 LTS) and `npm`.

```powershell
cd apps/web
npm install
npm run dev
```

Open the local Vite URL printed in your terminal (typically `http://localhost:5173`).

Useful frontend checks:

```powershell
cd apps/web
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## Quickstart 2 — `uv` Python 3.12 Spike (`services/worker` & `apps/api`)

Both Python services target **Python `>=3.12,<3.13`** managed cleanly with [`uv`](https://docs.astral.sh/uv/). On Windows, see [docs/dev/local-setup-windows.md](docs/dev/local-setup-windows.md) for PowerShell syntax, WSL2 `.wslconfig` memory tuning, and `WindowsSelectorEventLoopPolicy` notes.

### Worker (`doc-worker`) Environment & Golden Spike

```powershell
cd services/worker
uv venv --python 3.12
uv sync --extra dev
```

Generate the 100% synthetic test corpus and run the worker tests / benchmarks (once Wave 1 modules are present):

```powershell
# Generate 100-doc synthetic spike corpus (0 real PII)
uv run --project services/worker python scripts/generate_golden_corpus.py --count 100

# Run worker unit tests and benchmark evaluation
uv run --project services/worker pytest tests/worker tests/benchmarks -v
```

### Control Plane API (`privacy-core`) Environment

```powershell
cd apps/api
uv venv --python 3.12
uv sync --extra dev
```

Run FastAPI locally (development mode, after PostgreSQL and MinIO are running):

```powershell
uv run --project apps/api uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Run API and negative security tests:

```powershell
uv run --project apps/api pytest tests/api tests/security -v
```

---

## Quickstart 3 — Local Docker Stack (`<3 GB RAM`)

The local `docker-compose.yml` stack brings up `postgres:16-alpine`, `minio`, `api` (`privacy-core`), and `worker` (`doc-worker`) under a 3 GB memory envelope, with an optional `--profile av` ClamAV scanner.

1. **Copy environment template** (never edit or commit real secrets into `.env` without checking `.gitignore`; `.agents/hooks.json` blocks accidental `.env` writes by agents):
   ```powershell
   Copy-Item .env.example .env
   ```
   *(If `.env.example` is not yet generated in your branch, configure `DATABASE_URL`, `S3_ENDPOINT`, `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, and local dev KMS test keys per `infra/` docs.)*

2. **Start core services:**
   ```powershell
   docker compose up -d postgres minio api worker
   ```
   Optional antivirus profile (adds ClamAV with `ConcurrentDatabaseReload no`):
   ```powershell
   docker compose --profile av up -d
   ```

3. **Apply Alembic database migrations** (using the `app_migrator` role; runtime traffic uses `app_runtime` with `NOBYPASSRLS`):
   ```powershell
   docker compose exec api alembic upgrade head
   ```

4. **Verify service health:**
   - Liveness: `GET http://127.0.0.1:8000/api/v1/healthz`
   - Readiness (Postgres, Object Storage, KMS): `GET http://127.0.0.1:8000/api/v1/readyz`

---

## Repository Layout

```text
.
├── AGENTS.md                       # Non-negotiable workspace engineering invariants
├── README.md                       # Quickstart & architecture overview
├── docker-compose.yml              # Local <3 GB RAM stack (postgres, minio, api, worker)
├── .agents/
│   ├── hooks.json                  # PreToolUse guard (.env protection + forbidden import block)
│   ├── rules/                      # Scoped rules (RLS, forensic redaction, API contracts)
│   └── skills/                     # Repeatable verification & handoff workflows
├── contracts/
│   ├── openapi.yaml                # Frozen v1 Control Plane OpenAPI 3.1 contract
│   └── worker_schemas.json         # Frozen JSON Schema for zero-egress doc-worker IPC
├── apps/
│   ├── api/                        # privacy-core (FastAPI control plane, Alembic, RBAC, KMS)
│   └── web/                        # web-studio (React 19 + Vite + pdfjs-dist + jszip SPA)
├── services/
│   └── worker/                     # doc-worker (zero-egress extractor, OCR, PII, redaction, verifier)
├── scripts/                        # Synthetic corpus generator & offline ONNX export tools
├── fixtures/synthetic/             # 100% synthetic Indian PII & clean negative-control fixtures
├── tests/
│   ├── api/                        # Control plane API tests
│   ├── worker/                     # Extractor, PII, OCR, and forensic redaction tests
│   ├── benchmarks/                 # Golden corpus Tier-0 recall, span F1, and <3% FPR harness
│   ├── security/                   # Negative RLS, RBAC, XXE/zip-bomb, crypto, license tests
│   ├── load/                       # k6 & latency benchmark scripts
│   └── e2e/                        # End-to-end workspace tests
├── infra/                          # India-resident Terraform & deployment configs (blr1 / ap-south-1)
└── docs/
    ├── dev/                        # Developer environment setup guides (Windows, etc.)
    ├── ops/                        # Hardware, WSL2, and runtime tuning guides
    ├── architecture/               # System topology, pipeline diagrams, and ADRs
    ├── security/                   # Threat model (OWASP/DPDP/CERT-In) & DPA terminology
    ├── product/                    # MVP PRD & compliance profile presets
    ├── validation/                 # 90-day customer validation & brand clearance checklists
    └── handoffs/                   # Specialist milestone handoff records
```

---

## Frozen Contracts & Developer Customizations

- **API Contract:** [contracts/openapi.yaml](contracts/openapi.yaml) — `/api/v1` path versioning, RFC 9457-inspired `ErrorEnvelope`, keyset cursor pagination, `Idempotency-Key` on mutating endpoints (`POST /documents/uploads`, `POST /documents/{doc_id}/sanitize`), and zero raw PII fields.
- **Worker Contract:** [contracts/worker_schemas.json](contracts/worker_schemas.json) — `NormalizedDocument`, `TextSpan`, `DetectedEntityCandidate`, `RedactionDecision`, `VerificationReport`, and `RedactionOutput`.
- **Scoped Agent Rules:**
  - [.agents/rules/security-rls.md](.agents/rules/security-rls.md)
  - [.agents/rules/forensic-redaction.md](.agents/rules/forensic-redaction.md)
  - [.agents/rules/api-contracts.md](.agents/rules/api-contracts.md)
- **Workspace Skills:**
  - [.agents/skills/verify-rls/SKILL.md](.agents/skills/verify-rls/SKILL.md)
  - [.agents/skills/run-golden-benchmark/SKILL.md](.agents/skills/run-golden-benchmark/SKILL.md)
  - [.agents/skills/milestone-handoff/SKILL.md](.agents/skills/milestone-handoff/SKILL.md)
- **Windows Setup Guide:** [docs/dev/local-setup-windows.md](docs/dev/local-setup-windows.md)
