"""Host-side pre-signed blob fetcher and ephemeral tmpfs staging bridge.

Boundary contract:
  - `fetcher.py` runs OUTSIDE the zero-egress sandbox (on the worker host/control bridge)
    with access ONLY to short-lived pre-signed URLs for a single job.
  - It downloads the input blob into an ephemeral RAM tmpfs directory, verifies SHA-256
    integrity and max byte limits, invokes `sandbox_runner.run_sandboxed_job` with zero
    network or credential access, verifies the sanitized output artifact, optionally
    uploads the output via pre-signed PUT URL, and wipes the ephemeral directory.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import shutil
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from sandbox_runner import SandboxConfig, SandboxExecutionResult, run_sandboxed_job

logger = logging.getLogger(__name__)

CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_INPUT_BYTES = 100 * 1024 * 1024  # 100 MiB
SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "100.100.100.200"})


class FetcherError(RuntimeError):
    """Base error for pre-signed fetch, validation, or upload failures."""


class FetchSecurityError(FetcherError):
    """Raised on unsafe URLs, filenames, SSRF targets, or path traversal."""


class FetchIntegrityError(FetcherError):
    """Raised when downloaded or produced SHA-256 or byte limits fail verification."""


@dataclass(frozen=True)
class FetchJobSpec:
    """Job specification for staging a single document into the zero-egress sandbox."""

    job_id: str
    download_url: str
    expected_input_sha256: str
    input_filename: str
    output_filename: str
    worker_cmd: list[str]
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    upload_url: str | None = None
    expected_output_content_type: str = "application/octet-stream"

    def __post_init__(self) -> None:
        validate_safe_filename(self.input_filename)
        validate_safe_filename(self.output_filename)
        validate_presigned_url(self.download_url)
        if self.upload_url is not None:
            validate_presigned_url(self.upload_url)
        if not SHA256_HEX_RE.match(self.expected_input_sha256):
            raise FetchSecurityError("expected_input_sha256 must be a 64-char lowercase hex digest")
        if self.max_input_bytes <= 0 or self.max_input_bytes > 250 * 1024 * 1024:
            raise FetchSecurityError(f"max_input_bytes out of bounds: {self.max_input_bytes}")
        if not self.worker_cmd:
            raise FetchSecurityError("worker_cmd must not be empty")


@dataclass(frozen=True)
class FetchExecutionOutput:
    """Verified metadata after sandboxed processing (zero raw PII)."""

    job_id: str
    input_sha256: str
    output_sha256: str
    output_bytes: int
    uploaded: bool
    sandbox_result: SandboxExecutionResult


def validate_safe_filename(filename: str) -> str:
    """Reject directory separators, traversal tokens, and control characters."""
    if "/" in filename or "\\" in filename or "\x00" in filename or ".." in filename:
        raise FetchSecurityError(f"Unsafe filename rejected: {filename!r}")
    if not SAFE_FILENAME_RE.match(filename):
        raise FetchSecurityError(f"Invalid filename format: {filename!r}")
    return filename


def validate_presigned_url(url: str) -> urllib.parse.ParseResult:
    """Enforce http/https scheme and block cloud metadata SSRF endpoints."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"https", "http"}:
        raise FetchSecurityError(f"Unsupported URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if not host or host in BLOCKED_METADATA_HOSTS:
        raise FetchSecurityError(f"Blocked or missing target host: {host!r}")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise FetchSecurityError(f"Blocked non-routable IP target: {host}")
    except ValueError:
        pass
    return parsed


def select_ram_tmpfs_root(preferred_root: Path | None = None) -> Path:
    """Choose `/dev/shm` when available on Linux, otherwise system temp dir."""
    if preferred_root is not None:
        return preferred_root
    shm = Path("/dev/shm")
    if os.name == "posix" and shm.exists() and shm.is_dir() and os.access(shm, os.W_OK):
        return shm
    return Path(tempfile.gettempdir())


class EphemeralJobWorkspace:
    """Context manager providing isolated input/output staging directories with guaranteed wipe."""

    def __init__(self, job_id: str, ram_root: Path | None = None) -> None:
        safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", job_id)[:24] or "job"
        self.base_root = select_ram_tmpfs_root(ram_root)
        self.job_dir: Path | None = None
        self.input_dir: Path | None = None
        self.output_dir: Path | None = None
        self._prefix = f"cg-{safe_id}-"

    def __enter__(self) -> Self:
        self.base_root.mkdir(parents=True, exist_ok=True)
        self.job_dir = Path(tempfile.mkdtemp(prefix=self._prefix, dir=str(self.base_root)))
        self.input_dir = self.job_dir / "in"
        self.output_dir = self.job_dir / "out"
        self.input_dir.mkdir(mode=0o755)
        self.output_dir.mkdir(mode=0o700)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self.job_dir is not None and self.job_dir.exists():
            shutil.rmtree(self.job_dir, ignore_errors=True)


def stream_download_verified(
    url: str,
    dest_path: Path,
    *,
    expected_sha256: str,
    max_bytes: int,
    timeout_seconds: int = 30,
) -> int:
    """Stream pre-signed GET URL to disk with byte-cap and SHA-256 verification."""
    validate_presigned_url(url)
    request = urllib.request.Request(url, method="GET")
    hasher = hashlib.sha256()
    total_bytes = 0

    with urllib.request.urlopen(request, timeout=timeout_seconds) as resp:
        content_len_hdr = resp.headers.get("Content-Length")
        if content_len_hdr is not None and int(content_len_hdr) > max_bytes:
            raise FetchIntegrityError(
                f"Remote Content-Length {content_len_hdr} exceeds cap {max_bytes}"
            )
        with dest_path.open("wb") as out_file:
            while True:
                chunk = resp.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise FetchIntegrityError(
                        f"Downloaded bytes {total_bytes} exceeded max_input_bytes={max_bytes}"
                    )
                hasher.update(chunk)
                out_file.write(chunk)

    actual_sha256 = hasher.hexdigest()
    if actual_sha256 != expected_sha256:
        dest_path.unlink(missing_ok=True)
        raise FetchIntegrityError(
            f"Input SHA-256 mismatch: expected={expected_sha256}, actual={actual_sha256}"
        )
    return total_bytes


def upload_verified_output(
    url: str,
    source_path: Path,
    *,
    content_type: str = "application/octet-stream",
    timeout_seconds: int = 30,
) -> None:
    """Upload sanitized artifact to pre-signed PUT URL."""
    validate_presigned_url(url)
    payload = source_path.read_bytes()
    request = urllib.request.Request(
        url,
        data=payload,
        method="PUT",
        headers={
            "Content-Type": content_type,
            "Content-Length": str(len(payload)),
        },
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as resp:
        status = getattr(resp, "status", 200)
        if status < 200 or status >= 300:
            raise FetcherError(f"Pre-signed upload failed with HTTP {status}")


def _resolve_output_file(output_dir: Path, output_filename: str) -> Path:
    validate_safe_filename(output_filename)
    candidate = output_dir / output_filename
    if candidate.is_symlink():
        raise FetchSecurityError("Symlink output artifact rejected")
    resolved = candidate.resolve()
    out_root = output_dir.resolve()
    if out_root not in resolved.parents:
        raise FetchSecurityError("Output artifact path escaped staging directory")
    if not resolved.is_file():
        raise FetchIntegrityError(f"Expected sanitized output missing: {output_filename}")
    return resolved


def execute_isolated_pipeline(
    spec: FetchJobSpec,
    *,
    sandbox_config: SandboxConfig | None = None,
    ram_root: Path | None = None,
    runner: Callable[..., SandboxExecutionResult] = run_sandboxed_job,
    downloader: Callable[..., int] = stream_download_verified,
    uploader: Callable[..., None] = upload_verified_output,
) -> FetchExecutionOutput:
    """Stage input in RAM tmpfs, run zero-egress sandbox, verify & upload output, wipe."""
    with EphemeralJobWorkspace(spec.job_id, ram_root=ram_root) as workspace:
        assert workspace.input_dir is not None and workspace.output_dir is not None
        staged_in = workspace.input_dir / spec.input_filename

        in_bytes = downloader(
            spec.download_url,
            staged_in,
            expected_sha256=spec.expected_input_sha256,
            max_bytes=spec.max_input_bytes,
        )
        logger.info("staged_input job_id=%s bytes=%d", spec.job_id, in_bytes)

        sandbox_result = runner(
            job_id=spec.job_id,
            input_dir=workspace.input_dir,
            output_dir=workspace.output_dir,
            worker_cmd=spec.worker_cmd,
            config=sandbox_config,
        )

        output_file = _resolve_output_file(workspace.output_dir, spec.output_filename)
        out_hash = hashlib.sha256(output_file.read_bytes()).hexdigest()
        out_size = output_file.stat().st_size

        uploaded = False
        if spec.upload_url is not None:
            uploader(
                spec.upload_url,
                output_file,
                content_type=spec.expected_output_content_type,
            )
            uploaded = True

        logger.info(
            "isolated_pipeline_complete job_id=%s output_bytes=%d output_sha256=%s uploaded=%s",
            spec.job_id,
            out_size,
            out_hash,
            uploaded,
        )

        return FetchExecutionOutput(
            job_id=spec.job_id,
            input_sha256=spec.expected_input_sha256,
            output_sha256=out_hash,
            output_bytes=out_size,
            uploaded=uploaded,
            sandbox_result=sandbox_result,
        )
