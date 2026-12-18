# Specialist Handoff — `w1-infra-devops`

1. **Files Created / Modified**
   - `docker-compose.yml` — Local dev stack (<3 GB RAM: `postgres:16-alpine` 512m, `minio` 384m + `minio-init` 64m, `api` 512m, `worker` 1024m; optional `--profile av` `clamav` 1024m).
   - `infra/docker/clamav/clamd.conf` — ClamAV daemon config setting `ConcurrentDatabaseReload no` to prevent RAM doubling on signature reload.
   - `apps/api/Dockerfile` — Hardened Python 3.12 multi-stage Dockerfile for `privacy-core` (UID/GID `10001`, read-only rootfs compatible, build-time assertion banning `fitz`/`pymupdf`/`litellm`/`llm_guard` and C/C++ doc parsers).
   - `services/worker/Dockerfile` — Hardened Python 3.12 multi-stage Dockerfile for `doc-worker` (UID/GID `10001`, offline `MODEL_DIR=/models`, `tesseract-ocr-eng`, build-time assertion banning `fitz`/`pymupdf`/`litellm`/`llm_guard` and `.pkl`/`.pt`/`.pth`/`.ckpt` weights).
   - `services/worker/sandbox_runner.py` — Hardened gVisor (`--runtime=runsc`) sandbox runner enforcing `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, UID `10001:10001`, RAM `tmpfs` split (`/tmp` + `/work`), env allowlist/credential blocklist, and timeout container teardown.
   - `services/worker/fetcher.py` — Host-side pre-signed URL staging bridge with SSRF/filename validation, streaming byte-cap + SHA-256 verification, ephemeral RAM `tmpfs` workspace (`EphemeralJobWorkspace`), and guaranteed workspace wipe in `finally`.
   - `.github/workflows/ci.yml` — GitHub Actions CI covering `ruff`, `mypy`, `gitleaks`, `pip-audit` + license/forbidden-package gate, `pytest` (worker, infra, API, security), `Vitest` + strict CSP build check, `docker compose config`, and Terraform `fmt`/`validate`.
   - `infra/scripts/check_licenses_and_forbidden.py` — Static & active-env policy scanner banning `PyMuPDF`/`fitz`/`LiteLLM`/`llm-guard`, `apps/api` doc-parser imports, AGPL licenses, and `.pkl`/`.pt` weights.
   - `infra/scripts/test_infra_and_sandbox.py` — Unit and structural verification suite for `sandbox_runner.py`, `fetcher.py`, `docker-compose.yml`, Dockerfiles, CI, `.coderabbit.yaml`, and Terraform region locks.
   - `.coderabbit.yaml` — CodeRabbit PR review rules enforcing two-boundary isolation, zero-PII logging, forensic redaction, RLS, and India residency.
   - `infra/terraform/versions.tf`, `infra/terraform/variables.tf`, `infra/terraform/digitalocean.tf`, `infra/terraform/aws_mumbai.tf`, `infra/terraform/outputs.tf`, `infra/terraform/terraform.tfvars.example`, `infra/terraform/README.md` — India-resident Terraform skeleton locked to DigitalOcean Bangalore (`blr1`) and AWS Mumbai (`ap-south-1`, KMS CMK, S3 Object Lock WORM audit archive, SES v2).
   - `docs/handoffs/w1-infra-devops.md` — This specialist handoff report.

2. **Features Implemented**
   - **Local Compose Stack (<3 GB RAM):** Core services total `2432m` (`postgres` 512m + `minio` 384m + `api` 512m + `worker` 1024m; `minio-init` exits after bucket creation). `worker` runs with `network_mode: "none"`, `read_only: true`, `cap_drop: [ALL]`, `user: "10001:10001"`, RAM `tmpfs` mounts, and zero DB/KMS/S3/AI credentials. Optional `--profile av` adds `clamav` with `ConcurrentDatabaseReload no`.
   - **Hardened Multi-Stage Containers & Sandbox Execution:** `apps/api/Dockerfile` and `services/worker/Dockerfile` build Python 3.12 virtualenvs in a builder stage, copy into slim runtime images running as `10001:10001`, and fail the build if forbidden packages or raw `.pkl`/`.pt` files appear. `sandbox_runner.py` fails closed if gVisor `runsc` is unavailable (`require_gvisor=True`) and scrubs/blocks any credential-like environment variables. `fetcher.py` isolates all network I/O outside the sandbox, verifies input/output SHA-256 digests, blocks metadata IPs, and wipes ephemeral staging dirs on exit or failure.
   - **CI/CD & CodeRabbit:** `.github/workflows/ci.yml` gates PRs and `main` pushes on `ruff`, `mypy`, `gitleaks`, `pip-audit`, `pip-licenses` (AGPL block), `check_licenses_and_forbidden.py`, `pytest`, `Vitest` + CSP check, `docker compose config -q`, and `terraform fmt`/`validate`.
   - **India-Resident Terraform Skeleton:** Variable validations enforce `do_region == "blr1"` and `aws_region == "ap-south-1"`, provisioning DO VPC, Managed PostgreSQL 16 (firewall-locked to `privacy-core`), DO Spaces (24h ephemeral TTL), Cloud Firewalls, AWS Mumbai KMS CMK with rotation, S3 Object Lock WORM archive (`COMPLIANCE` in `prod`), and SES v2 TLS-enforced identity.

3. **Tests Executed**
   - `python infra/scripts/check_licenses_and_forbidden.py`
   - `pytest -v infra/scripts/test_infra_and_sandbox.py`

4. **Actual Test Output (Verbatim)**
   ```text
   [POLICY PASS] Zero forbidden packages, boundary violations, AGPL licenses, or .pkl/.pt weights found.
   ============================= test session starts =============================
   platform win32 -- Python 3.14.8, pytest-8.4.2, pluggy-1.7.0 -- C:\Users\prati\AppData\Local\Programs\Python\Python314\python.exe
   cachedir: .pytest_cache
   rootdir: C:\Users\prati\Downloads\cleargate
   plugins: anyio-4.15.1
   collecting ... collected 9 items

   infra/scripts/test_infra_and_sandbox.py::test_sandbox_config_enforces_gvisor_and_bounds PASSED [ 11%]
   infra/scripts/test_infra_and_sandbox.py::test_sandbox_env_scrubber_blocks_credentials PASSED [ 22%]
   infra/scripts/test_infra_and_sandbox.py::test_build_docker_command_hardening PASSED [ 33%]
   infra/scripts/test_infra_and_sandbox.py::test_run_sandboxed_job_fails_closed_without_runsc PASSED [ 44%]
   infra/scripts/test_infra_and_sandbox.py::test_run_sandboxed_job_timeout_forces_rm PASSED [ 55%]
   infra/scripts/test_infra_and_sandbox.py::test_fetcher_ssrf_and_filename_guards PASSED [ 66%]
   infra/scripts/test_infra_and_sandbox.py::test_fetcher_pipeline_download_sandbox_upload_and_wipe PASSED [ 77%]
   infra/scripts/test_infra_and_sandbox.py::test_compose_budget_and_security_invariants PASSED [ 88%]
   infra/scripts/test_infra_and_sandbox.py::test_dockerfiles_ci_coderabbit_and_terraform_invariants PASSED [100%]

   ============================== 9 passed in 1.01s ==============================
   ```

5. **Known Limitations / TODOs**
   - `docker`, `ruff`, `mypy`, and `terraform` CLIs are not installed in this Windows host environment, so `docker build`, `docker compose config`, `ruff`, `mypy`, and `terraform validate` were verified via YAML/HCL/AST static unit tests here and are configured to execute natively in GitHub Actions (`.github/workflows/ci.yml`).
   - `services/worker/Dockerfile` and `apps/api/Dockerfile` use `COPY . /app`; adding `.dockerignore` files in `apps/api/` and `services/worker/` (outside this role's file ownership) is recommended before production image builds.
   - Production remote Terraform backend (`Spaces` / `S3` + state locking) is intentionally left to `-backend-config` at bootstrap time.

6. **Security Concerns / Audit Notes**
   - Note that the local Windows host Python 3.14 global site-packages has `pymupdf` preinstalled externally; CI runs `--check-installed` inside fresh isolated `uv` virtual environments for `apps/api` and `services/worker` so host-global packages never mask or pollute dependency audits.
   - Production worker hosts in DigitalOcean `blr1` must install and register gVisor `runsc` in `/etc/docker/daemon.json`; `sandbox_runner.py` fails closed (`require_gvisor=True`) if `runsc` is absent.
   - `apps/api/Dockerfile` healthcheck probes `http://127.0.0.1:8000/api/v1/healthz`; verify `apps/api/app/main.py` exposes `/api/v1/healthz` (matching `contracts/openapi.yaml` `servers: - url: /api/v1`).

7. **Integration Requirements**
   - Lead Orchestrator / `@be-core-api`: ensure FastAPI app exposes `app.main:app` and `/api/v1/healthz`.
   - `@perf-hardware` / `@pii-detection`: place SHA-pinned ONNX models in `/models` (read-only bind mount `models_dir` passed to `SandboxConfig`).
   - Lead Orchestrator Wave 1 integration: run `docker compose config -q`, `ruff`, `mypy`, and `terraform validate` in Linux/WSL2 or CI runner.
