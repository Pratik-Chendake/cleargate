# Specialist Handoff — `w1-docs-dx-lead`

1. **Files Created / Modified**
   - `README.md` — Comprehensive standalone clean-room workspace overview, two-boundary architecture summary, non-negotiable security/licensing rules, repository layout, and quickstarts for the Phase 0 client-side Hidden-Leak Inspector (`apps/web`), `uv` Python 3.12 environments (`services/worker` & `apps/api`), and the `<3 GB RAM` local Docker stack.
   - `docs/dev/local-setup-windows.md` — Windows 11 developer setup guide covering `winget` prerequisites, `uv` Python 3.12 setup, `.wslconfig` 16 GB RAM limits, PowerShell 5.1 syntax caveats, `psycopg` `WindowsSelectorEventLoopPolicy` requirement, per-boundary setup/test commands, local Docker stack commands, and Windows troubleshooting.
   - `.agents/rules/security-rls.md` — Scoped Antigravity rule (`apps/api/**`, `tests/security/**`, `tests/api/**`) enforcing `organization_id UUID NOT NULL` leading indexes, `ENABLE + FORCE ROW LEVEL SECURITY`, `app_runtime` (`NOBYPASSRLS`) vs `app_migrator`, `with_tenant_tx()` transaction-local `set_config`, KMS AES-256-GCM AAD binding, forbidden `pseudonym_mappings` entity types, RBAC `vault:restore` separation, and zero raw PII persistence.
   - `.agents/rules/forensic-redaction.md` — Scoped Antigravity rule (`services/worker/**`, `tests/worker/**`, `tests/benchmarks/**`) enforcing forbidden package blocks (`PyMuPDF`/`fitz`, `LiteLLM`, `llm-guard`, `.pkl`/`.pt`), zero-egress sandbox isolation, 300-DPI bitmap raster burn-in + `pikepdf.Pdf.new()` rebuild/stripping, `defusedxml` + `lxml` DOCX/XLSX/CSV sanitization, Verhoeff D5 Aadhaar masking, and fail-closed `PostExportVerifier` (`DOC_REDACTION_VERIFICATION_FAILED`).
   - `.agents/rules/api-contracts.md` — Scoped Antigravity rule (`apps/api/**`, `apps/web/**`, `services/worker/**`, `contracts/**`) protecting Lead-owned frozen `contracts/openapi.yaml` and `contracts/worker_schemas.json`, `/api/v1` versioning, RFC 9457-inspired `ErrorEnvelope`, `Idempotency-Key` headers, keyset cursor pagination, normalized `[0.0, 1.0]` bounding boxes, zero-PII payloads, and `apps/web` strict CSP (`no-eval`).
   - `.agents/skills/verify-rls/SKILL.md` — Antigravity skill (`name: verify-rls`) detailing PostgreSQL RLS catalog/migration audit steps and execution of `tests/security/test_rls_isolation.py`.
   - `.agents/skills/run-golden-benchmark/SKILL.md` — Antigravity skill (`name: run-golden-benchmark`) detailing synthetic corpus generation (`scripts/generate_golden_corpus.py`) and benchmark/verification gates (`tests/worker`, `tests/benchmarks`).
   - `.agents/skills/milestone-handoff/SKILL.md` — Antigravity skill (`name: milestone-handoff`) encoding ownership checks, forbidden-import/zero-PII checks, and `docs/handoffs/TEMPLATE.md` completion steps.
   - `docs/handoffs/w1-docs-dx-lead.md` — This specialist handoff report.

2. **Features Implemented**
   - Standalone clean-room developer documentation aligned strictly with `AGENTS.md`, `contracts/openapi.yaml`, `contracts/worker_schemas.json`, `apps/api/pyproject.toml`, `services/worker/pyproject.toml`, `apps/web/package.json`, and `.agents/hooks.json`.
   - Scoped Antigravity rules (all `< 3 KB`, well under the 24 KB per-file cap) using valid `trigger: glob` YAML frontmatter.
   - Three Antigravity skills with valid `yaml.safe_load`-verified frontmatter (`name`, `description`) matching each skill directory name.
   - Verified `AGENTS.md` and `.agents/hooks.json` remain unmodified.

3. **Tests Executed**
   - Structure, size, and protected-file existence check:
     ```powershell
     python -c "import os, re, pathlib ... "
     ```
   - Protected files diff check (`AGENTS.md`, `.agents/hooks.json`):
     ```powershell
     git diff -- AGENTS.md .agents/hooks.json
     ```
   - Strict YAML frontmatter parse check via `yaml.safe_load`:
     ```powershell
     python -c "import pathlib, yaml ... "
     ```

4. **Actual Test Output (Verbatim)**
   ```text
   Rules found: 3
     OK .agents/rules/api-contracts.md (2024 bytes)
     OK .agents/rules/forensic-redaction.md (2607 bytes)
     OK .agents/rules/security-rls.md (2218 bytes)
   Skills found: 3
     OK .agents/skills/milestone-handoff/SKILL.md (name=milestone-handoff)
     OK .agents/skills/run-golden-benchmark/SKILL.md (name=run-golden-benchmark)
     OK .agents/skills/verify-rls/SKILL.md (name=verify-rls)
     EXISTS README.md (10650 bytes)
     EXISTS docs/dev/local-setup-windows.md (5891 bytes)
     EXISTS AGENTS.md (3005 bytes)
     EXISTS .agents/hooks.json (574 bytes)
   ```
   ```text
   YAML OK: .agents/rules/api-contracts.md -> keys=['trigger', 'globs', 'description']
   YAML OK: .agents/rules/forensic-redaction.md -> keys=['trigger', 'globs', 'description']
   YAML OK: .agents/rules/security-rls.md -> keys=['trigger', 'globs', 'description']
   YAML OK: .agents/skills/milestone-handoff/SKILL.md -> keys=['name', 'description']
   YAML OK: .agents/skills/run-golden-benchmark/SKILL.md -> keys=['name', 'description']
   YAML OK: .agents/skills/verify-rls/SKILL.md -> keys=['name', 'description']
   ```
   (`git diff -- AGENTS.md .agents/hooks.json` exited with code 0 and empty output.)

5. **Known Limitations / TODOs**
   - Wave 1 code/infra deliverables (`docker-compose.yml`, `.env.example`, `scripts/generate_golden_corpus.py`, `docs/ops/windows-hardware-wsl-guide.md`, `tests/security/test_rls_isolation.py`, `tests/benchmarks/`) are being authored concurrently by sibling specialists in Wave 1; commands documented in `README.md`, `docs/dev/local-setup-windows.md`, and the `.agents/skills/*/SKILL.md` runbooks assume Wave 1 integration completes cleanly.
   - Once `@infra-devops` and `@perf-hardware` land `docker-compose.yml`, `.env.example`, and `docs/ops/windows-hardware-wsl-guide.md`, verify exact CLI flags/service names during Wave 1 integration.

6. **Security Concerns / Audit Notes**
   - Zero real PII, credentials, or external repository references were introduced anywhere in documentation, rules, or skills.
   - `.agents/hooks.json` and `AGENTS.md` were preserved unmodified.
   - Public brand titles remain decoupled from internal codename `cleargate` pending IP India Nice Class 9 & 42 clearance.

7. **Integration Requirements**
   - Lead Orchestrator should verify cross-links after Wave 1 merge—specifically `docs/ops/windows-hardware-wsl-guide.md`, `.env.example` / `docker-compose.yml` service names (`postgres`, `minio`, `api`, `worker`, profile `av`), `scripts/generate_golden_corpus.py --count` CLI flags, and `tests/security/test_rls_isolation.py` path.
