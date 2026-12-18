"""Verification tests for docker-compose, Dockerfiles, CI, Terraform, fetcher, and sandbox_runner."""

from __future__ import annotations

import hashlib
import http.server
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_DIR = REPO_ROOT / "services" / "worker"
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))
if str(REPO_ROOT / "infra" / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "infra" / "scripts"))

import check_licenses_and_forbidden
import fetcher
import sandbox_runner


def _parse_mem_mb(mem_str: str) -> int:
    m = re.fullmatch(r"(\d+)([mMgG])", mem_str.strip())
    assert m is not None, f"Unexpected memory format: {mem_str}"
    val = int(m.group(1))
    return val * 1024 if m.group(2).lower() == "g" else val


class _TestBlobHandler(http.server.BaseHTTPRequestHandler):
    payload: bytes = b"synthetic-pdf-payload-1234"
    uploaded: bytes | None = None

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)

    def do_PUT(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        type(self).uploaded = self.rfile.read(length)
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def test_sandbox_config_enforces_gvisor_and_bounds() -> None:
    with pytest.raises(sandbox_runner.SandboxSecurityError):
        sandbox_runner.SandboxConfig(runtime="runc", require_gvisor=True)

    dev_cfg = sandbox_runner.SandboxConfig(runtime="runc", require_gvisor=False)
    assert dev_cfg.runtime == "runc"

    with pytest.raises(sandbox_runner.SandboxSecurityError):
        sandbox_runner.SandboxConfig(pids_limit=2)


def test_sandbox_env_scrubber_blocks_credentials() -> None:
    for bad_key in (
        "DATABASE_URL",
        "AWS_SECRET_ACCESS_KEY",
        "KMS_KEY_ID",
        "JWT_SECRET_KEY",
        "OPENAI_API_KEY",
        "S3_ACCESS_KEY_ID",
        "UNAPPROVED_VAR",
    ):
        with pytest.raises(sandbox_runner.SandboxSecurityError):
            sandbox_runner.build_sanitized_env({bad_key: "secret"})

    env = sandbox_runner.build_sanitized_env({"OMP_NUM_THREADS": "2"})
    assert env["OMP_NUM_THREADS"] == "2"
    assert env["HF_HUB_OFFLINE"] == "1"


def test_build_docker_command_hardening(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    models_dir = tmp_path / "models"
    in_dir.mkdir()
    out_dir.mkdir()
    models_dir.mkdir()

    cfg = sandbox_runner.SandboxConfig(models_dir=models_dir)
    cmd = sandbox_runner.build_docker_command(
        job_id="job-123",
        container_name="doc-worker-job-123",
        input_dir=in_dir,
        output_dir=out_dir,
        worker_cmd=["python", "-m", "app.cli", "/in/doc.pdf", "/out/doc.pdf"],
        config=cfg,
    )

    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "10001:10001" in cmd
    assert "--runtime" in cmd and cmd[cmd.index("--runtime") + 1] == "runsc"
    assert any(arg == "/tmp:rw,noexec,nosuid,nodev,size=256m" for arg in cmd)
    assert any(arg == "/work:rw,noexec,nosuid,nodev,size=512m" for arg in cmd)
    assert any("dst=/in,readonly" in arg for arg in cmd)
    assert any(arg.endswith("dst=/out") for arg in cmd)
    assert any("dst=/models,readonly" in arg for arg in cmd)


def test_run_sandboxed_job_fails_closed_without_runsc(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()
    monkeypatch.setattr(sandbox_runner, "probe_runsc_available", lambda *_a: False)

    with pytest.raises(sandbox_runner.SandboxSecurityError):
        sandbox_runner.run_sandboxed_job(
            job_id="job-no-runsc",
            input_dir=in_dir,
            output_dir=out_dir,
            worker_cmd=["python", "--version"],
        )


def test_run_sandboxed_job_timeout_forces_rm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()
    monkeypatch.setattr(sandbox_runner, "probe_runsc_available", lambda *_a: True)

    removed: list[str] = []
    monkeypatch.setattr(sandbox_runner, "_force_remove_container", lambda _bin, cname: removed.append(cname))

    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=["docker"], timeout=5)

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(sandbox_runner.SandboxTimeoutError):
        sandbox_runner.run_sandboxed_job(
            job_id="job-timeout",
            input_dir=in_dir,
            output_dir=out_dir,
            worker_cmd=["python", "-c", "pass"],
            config=sandbox_runner.SandboxConfig(timeout_seconds=5),
        )
    assert len(removed) == 1 and removed[0].startswith("doc-worker-job-timeout-")


def test_fetcher_ssrf_and_filename_guards() -> None:
    for bad_name in ("../secret.pdf", "a/b.pdf", "a\\b.pdf", "bad\x00.pdf", ".hidden"):
        with pytest.raises(fetcher.FetchSecurityError):
            fetcher.validate_safe_filename(bad_name)

    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/a.pdf",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        with pytest.raises(fetcher.FetchSecurityError):
            fetcher.validate_presigned_url(bad_url)


def test_fetcher_pipeline_download_sandbox_upload_and_wipe(tmp_path: Path) -> None:
    payload = b"%PDF-1.7 synthetic document bytes"
    _TestBlobHandler.payload = payload
    _TestBlobHandler.uploaded = None
    expected_in_sha = hashlib.sha256(payload).hexdigest()

    server = http.server.HTTPServer(("127.0.0.1", 0), _TestBlobHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    staged_dirs: list[Path] = []
    sanitized_bytes = b"%PDF-1.7 sanitized-rasterized"

    def fake_runner(
        *,
        job_id: str,
        input_dir: Path,
        output_dir: Path,
        worker_cmd: list[str],
        config: sandbox_runner.SandboxConfig | None = None,
    ) -> sandbox_runner.SandboxExecutionResult:
        staged_dirs.append(input_dir.parent)
        assert (input_dir / "input.pdf").read_bytes() == payload
        (output_dir / "sanitized.pdf").write_bytes(sanitized_bytes)
        return sandbox_runner.SandboxExecutionResult(
            job_id=job_id,
            container_name="mock-container",
            exit_code=0,
            duration_ms=12,
            stdout="ok",
            stderr="",
        )

    try:
        spec = fetcher.FetchJobSpec(
            job_id="job-e2e-1",
            download_url=f"http://127.0.0.1:{port}/in.pdf",
            expected_input_sha256=expected_in_sha,
            input_filename="input.pdf",
            output_filename="sanitized.pdf",
            worker_cmd=["python", "-m", "app.cli"],
            upload_url=f"http://127.0.0.1:{port}/out.pdf",
        )
        result = fetcher.execute_isolated_pipeline(spec, ram_root=tmp_path, runner=fake_runner)
        assert result.output_sha256 == hashlib.sha256(sanitized_bytes).hexdigest()
        assert result.output_bytes == len(sanitized_bytes)
        assert result.uploaded is True
        assert _TestBlobHandler.uploaded == sanitized_bytes
        assert len(staged_dirs) == 1 and not staged_dirs[0].exists()

        # SHA-256 mismatch must fail closed and wipe workspace
        bad_spec = fetcher.FetchJobSpec(
            job_id="job-bad-sha",
            download_url=f"http://127.0.0.1:{port}/in.pdf",
            expected_input_sha256="0" * 64,
            input_filename="input.pdf",
            output_filename="sanitized.pdf",
            worker_cmd=["python", "-m", "app.cli"],
        )
        with pytest.raises(fetcher.FetchIntegrityError):
            fetcher.execute_isolated_pipeline(bad_spec, ram_root=tmp_path, runner=fake_runner)
        assert list(tmp_path.iterdir()) == []
    finally:
        server.shutdown()
        server.server_close()


def test_compose_budget_and_security_invariants() -> None:
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    core_mem_mb = sum(_parse_mem_mb(services[name]["mem_limit"]) for name in ("postgres", "minio", "api", "worker"))
    assert core_mem_mb < 3072, f"Core compose RAM {core_mem_mb} MiB must be < 3072 MiB"

    assert services["postgres"]["image"] == "postgres:16-alpine"
    worker = services["worker"]
    assert worker["network_mode"] == "none"
    assert worker["read_only"] is True
    assert "ALL" in worker["cap_drop"]
    assert worker["user"] == "10001:10001"
    for env_key in worker["environment"]:
        assert not sandbox_runner.FORBIDDEN_ENV_PATTERN.search(env_key), f"Forbidden env in worker: {env_key}"

    clamav = services["clamav"]
    assert "av" in clamav["profiles"]
    clamd_conf = (REPO_ROOT / "infra" / "docker" / "clamav" / "clamd.conf").read_text(encoding="utf-8")
    assert "ConcurrentDatabaseReload no" in clamd_conf


def test_dockerfiles_ci_coderabbit_and_terraform_invariants() -> None:
    for df_path in (REPO_ROOT / "apps" / "api" / "Dockerfile", REPO_ROOT / "services" / "worker" / "Dockerfile"):
        text = df_path.read_text(encoding="utf-8")
        assert "FROM python:3.12-slim AS builder" in text
        assert "FROM python:3.12-slim AS runtime" in text
        assert "USER 10001:10001" in text
        assert "pymupdf" in text.lower() and "litellm" in text.lower()  # build-time assertion present

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    ci_raw = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "jobs" in ci
    for required_tool in ("ruff", "mypy", "gitleaks", "pip-audit", "pytest", "npm run test"):
        assert required_tool in ci_raw

    coderabbit = yaml.safe_load((REPO_ROOT / ".coderabbit.yaml").read_text(encoding="utf-8"))
    assert coderabbit["reviews"]["request_changes_workflow"] is True

    tf_vars = (REPO_ROOT / "infra" / "terraform" / "variables.tf").read_text(encoding="utf-8")
    assert 'var.do_region == "blr1"' in tf_vars
    assert 'var.aws_region == "ap-south-1"' in tf_vars

    assert check_licenses_and_forbidden.main(["--repo-root", str(REPO_ROOT)]) == 0
