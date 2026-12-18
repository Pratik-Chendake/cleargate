"""Hardened zero-egress gVisor sandbox runner for doc-worker.

Executes document parsing, OCR, PII detection, and forensic redaction jobs inside an
isolated container with:
  - gVisor (`--runtime=runsc`) by default (fail-closed unless explicitly disabled for dev)
  - `--network=none` (zero egress)
  - `--read-only` root filesystem
  - `--cap-drop=ALL` and `no-new-privileges:true`
  - non-root UID/GID `10001:10001`
  - split RAM `tmpfs` mounts (`/tmp` and `/work`) with `noexec,nosuid,nodev`
  - explicit environment allowlist (zero DB, KMS, S3, or AI API credentials)
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

SANDBOX_UID_GID = "10001:10001"
DEFAULT_WORKER_IMAGE = "cleargate/doc-worker:latest"
DEFAULT_RUNTIME = "runsc"

# Only non-sensitive execution tuning variables may enter the zero-egress sandbox.
ALLOWED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "MODEL_DIR",
        "HF_HUB_OFFLINE",
        "TRANSFORMERS_OFFLINE",
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "PYTHONUNBUFFERED",
        "PYTHONDONTWRITEBYTECODE",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
    }
)

# Defense-in-depth blocklist for credential-shaped keys even if someone alters defaults.
FORBIDDEN_ENV_PATTERN = re.compile(
    r"(DATABASE|POSTGRES|PGPASSWORD|AWS_|S3_|MINIO_|KMS_|JWT_|SECRET|TOKEN|PASSWORD|API_KEY|OPENAI|ANTHROPIC|GEMINI|AZURE)",
    re.IGNORECASE,
)


class SandboxError(RuntimeError):
    """Base error for sandbox configuration or execution failures."""


class SandboxSecurityError(SandboxError):
    """Raised when a security invariant (gVisor, env isolation, path safety) is violated."""


class SandboxTimeoutError(SandboxError):
    """Raised when a sandboxed worker container exceeds its wall-clock deadline."""


@dataclass(frozen=True)
class SandboxConfig:
    """Immutable configuration for a single zero-egress doc-worker container."""

    image: str = DEFAULT_WORKER_IMAGE
    runtime: str = DEFAULT_RUNTIME
    require_gvisor: bool = True
    memory_limit: str = "1024m"
    cpus: str = "2.0"
    pids_limit: int = 128
    tmp_tmpfs_mb: int = 256
    work_tmpfs_mb: int = 512
    timeout_seconds: int = 120
    models_dir: Path | None = None
    docker_binary: str = "docker"
    extra_env: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.require_gvisor and self.runtime != "runsc":
            raise SandboxSecurityError(
                f"gVisor runtime 'runsc' is mandatory when require_gvisor=True (got {self.runtime!r})"
            )
        if self.pids_limit < 16 or self.pids_limit > 1024:
            raise SandboxSecurityError(f"pids_limit out of safe bounds: {self.pids_limit}")
        if self.tmp_tmpfs_mb <= 0 or self.work_tmpfs_mb <= 0:
            raise SandboxSecurityError("tmpfs sizes must be positive integers (MiB)")
        if self.timeout_seconds <= 0 or self.timeout_seconds > 900:
            raise SandboxSecurityError(f"timeout_seconds out of safe bounds: {self.timeout_seconds}")


@dataclass(frozen=True)
class SandboxExecutionResult:
    """Metadata returned from a completed sandbox run (zero raw PII)."""

    job_id: str
    container_name: str
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str


def build_sanitized_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Construct a strict allowlisted environment with zero credentials."""
    env: dict[str, str] = {
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "MODEL_DIR": "/models",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "OMP_NUM_THREADS": "4",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if not extra_env:
        return env

    for key, value in extra_env.items():
        if FORBIDDEN_ENV_PATTERN.search(key):
            raise SandboxSecurityError(f"Credential/secret env var forbidden in sandbox: {key}")
        if key not in ALLOWED_ENV_KEYS:
            raise SandboxSecurityError(f"Non-allowlisted env var rejected by sandbox: {key}")
        env[key] = str(value)
    return env


def probe_runsc_available(docker_binary: str = "docker") -> bool:
    """Check whether Docker reports the gVisor `runsc` runtime."""
    try:
        proc = subprocess.run(
            [docker_binary, "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and "runsc" in proc.stdout


def _validate_mount_dir(path: Path, label: str) -> Path:
    resolved = path.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise SandboxSecurityError(f"{label} directory does not exist: {resolved}")
    return resolved


def build_docker_command(
    *,
    job_id: str,
    container_name: str,
    input_dir: Path,
    output_dir: Path,
    worker_cmd: list[str],
    config: SandboxConfig,
) -> list[str]:
    """Assemble the exact hardened `docker run` argument vector."""
    if not worker_cmd:
        raise SandboxSecurityError("worker_cmd must not be empty")

    in_resolved = _validate_mount_dir(input_dir, "input_dir")
    out_resolved = _validate_mount_dir(output_dir, "output_dir")
    sanitized_env = build_sanitized_env(config.extra_env)

    cmd: list[str] = [
        config.docker_binary,
        "run",
        "--rm",
        "--name",
        container_name,
        "--init",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user",
        SANDBOX_UID_GID,
        f"--pids-limit={config.pids_limit}",
        f"--memory={config.memory_limit}",
        f"--memory-swap={config.memory_limit}",
        f"--cpus={config.cpus}",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,nodev,size={config.tmp_tmpfs_mb}m",
        "--tmpfs",
        f"/work:rw,noexec,nosuid,nodev,size={config.work_tmpfs_mb}m",
        "--mount",
        f"type=bind,src={in_resolved},dst=/in,readonly",
        "--mount",
        f"type=bind,src={out_resolved},dst=/out",
        "--label",
        f"cleargate.job_id={job_id}",
    ]

    if config.runtime:
        cmd.extend(["--runtime", config.runtime])

    if config.models_dir is not None:
        models_resolved = _validate_mount_dir(config.models_dir, "models_dir")
        cmd.extend(["--mount", f"type=bind,src={models_resolved},dst=/models,readonly"])

    for key in sorted(sanitized_env):
        cmd.extend(["-e", f"{key}={sanitized_env[key]}"])

    cmd.append(config.image)
    cmd.extend(worker_cmd)
    return cmd


def _force_remove_container(docker_binary: str, container_name: str) -> None:
    try:
        subprocess.run(
            [docker_binary, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.warning("Failed best-effort cleanup for container %s", container_name)


def run_sandboxed_job(
    *,
    job_id: str,
    input_dir: Path,
    output_dir: Path,
    worker_cmd: list[str],
    config: SandboxConfig | None = None,
) -> SandboxExecutionResult:
    """Execute a doc-worker job inside a zero-egress gVisor sandbox."""
    cfg = config or SandboxConfig()

    if cfg.require_gvisor and not probe_runsc_available(cfg.docker_binary):
        raise SandboxSecurityError(
            "gVisor runtime 'runsc' is not available on this host and require_gvisor=True. "
            "Install runsc or explicitly set require_gvisor=False in local dev only."
        )

    safe_job_token = re.sub(r"[^a-zA-Z0-9_-]", "", job_id)[:24] or "job"
    container_name = f"doc-worker-{safe_job_token}-{uuid.uuid4().hex[:8]}"

    cmd = build_docker_command(
        job_id=job_id,
        container_name=container_name,
        input_dir=input_dir,
        output_dir=output_dir,
        worker_cmd=worker_cmd,
        config=cfg,
    )

    started = time.monotonic()
    # Run with clean host environment so docker CLI inherits only PATH/DOCKER_HOST,
    # while container environment uses exclusively `sanitized_env` flags.
    host_env = {k: v for k, v in os.environ.items() if k in {"PATH", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "HOME", "USERPROFILE"}}

    try:
        proc = subprocess.run(
            cmd,
            env=host_env,
            capture_output=True,
            text=True,
            timeout=cfg.timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        _force_remove_container(cfg.docker_binary, container_name)
        raise SandboxTimeoutError(
            f"Sandbox job {job_id} exceeded timeout of {cfg.timeout_seconds}s"
        ) from exc

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "sandbox_job_completed job_id=%s exit_code=%d duration_ms=%d",
        job_id,
        proc.returncode,
        duration_ms,
    )
    if proc.returncode != 0:
        raise SandboxError(
            f"Sandbox job {job_id} failed with exit_code={proc.returncode}"
        )

    return SandboxExecutionResult(
        job_id=job_id,
        container_name=container_name,
        exit_code=proc.returncode,
        duration_ms=duration_ms,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
