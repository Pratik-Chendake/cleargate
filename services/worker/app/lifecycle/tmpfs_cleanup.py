"""Ephemeral RAM tmpfs workspace management and secure zero-fill cleanup."""

from __future__ import annotations

import os
import re
import time
import uuid
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_TMPFS_ROOT = Path(os.environ.get("TMPFS_WORK_ROOT", "/tmp/doc_worker_work"))
DEFAULT_TMPFS_MAX_AGE_SECONDS = 900
DEFAULT_SHRED_CHUNK_BYTES = 65_536
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class TmpfsSecurityError(RuntimeError):
    """Raised on path-traversal or symlink escape attempts inside tmpfs."""


class TmpfsCleanupReport(BaseModel):
    """Zero-PII summary of ephemeral tmpfs zeroization and removal."""

    model_config = ConfigDict(extra="forbid")

    dirs_removed: int = Field(default=0, ge=0)
    files_shredded: int = Field(default=0, ge=0)
    bytes_zeroed: int = Field(default=0, ge=0)
    errors: list[str] = Field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.errors) == 0


def _ensure_contained(target: Path, root: Path) -> Path:
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    if resolved_target == resolved_root:
        return resolved_target
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise TmpfsSecurityError("Path escapes configured tmpfs root") from exc
    return resolved_target


def secure_wipe_file(
    file_path: Path,
    root: Path,
    *,
    zero_fill: bool = True,
    chunk_size: int = DEFAULT_SHRED_CHUNK_BYTES,
) -> int:
    """Zero-fill and unlink a single file within ``root`` without following symlinks."""
    if file_path.is_symlink():
        # Never follow symlinks; only check parent containment and unlink the link itself.
        _ensure_contained(file_path.parent, root)
        file_path.unlink(missing_ok=True)
        return 0

    resolved = _ensure_contained(file_path, root)
    if not resolved.exists() or resolved.is_dir():
        return 0

    size = resolved.stat().st_size
    bytes_written = 0
    if zero_fill and size > 0:
        try:
            with resolved.open("r+b") as fh:
                zero_block = b"\x00" * min(chunk_size, size)
                remaining = size
                while remaining > 0:
                    write_len = min(len(zero_block), remaining)
                    fh.write(zero_block[:write_len] if write_len < len(zero_block) else zero_block)
                    remaining -= write_len
                    bytes_written += write_len
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        except OSError:
            # Ensure unlink still runs even if file was read-only or concurrently removed.
            pass

    try:
        resolved.unlink(missing_ok=True)
    except PermissionError:
        os.chmod(resolved, 0o600)
        resolved.unlink(missing_ok=True)
    return bytes_written


def secure_wipe_tree(
    target_dir: Path,
    root: Path,
    *,
    zero_fill: bool = True,
) -> TmpfsCleanupReport:
    """Recursively zero-fill files and remove ``target_dir`` inside ``root``."""
    report = TmpfsCleanupReport()

    if target_dir.is_symlink():
        _ensure_contained(target_dir.parent, root)
        target_dir.unlink(missing_ok=True)
        report.dirs_removed += 1
        return report

    resolved_root = root.resolve()
    resolved_dir = _ensure_contained(target_dir, resolved_root)
    if resolved_dir == resolved_root:
        raise TmpfsSecurityError("Refusing to wipe the tmpfs root directory itself")
    if not resolved_dir.exists():
        return report

    for dirpath, dirnames, filenames in os.walk(resolved_dir, topdown=False, followlinks=False):
        current_dir = Path(dirpath)
        for fname in filenames:
            fpath = current_dir / fname
            try:
                bytes_zeroed = secure_wipe_file(fpath, resolved_root, zero_fill=zero_fill)
                report.files_shredded += 1
                report.bytes_zeroed += bytes_zeroed
            except (OSError, TmpfsSecurityError) as exc:
                report.errors.append(f"file_wipe_failed:{type(exc).__name__}")

        for dname in dirnames:
            subdir = current_dir / dname
            if subdir.is_symlink():
                subdir.unlink(missing_ok=True)
                report.dirs_removed += 1

        try:
            current_dir.rmdir()
            report.dirs_removed += 1
        except OSError as exc:
            report.errors.append(f"dir_rmdir_failed:{type(exc).__name__}")

    return report


class JobTempWorkspace:
    """Ephemeral per-job tmpfs workspace with guaranteed zero-fill teardown."""

    def __init__(
        self,
        job_id: str,
        *,
        base_dir: str | Path = DEFAULT_TMPFS_ROOT,
        zero_fill: bool = True,
    ) -> None:
        if not _SAFE_JOB_ID_RE.match(job_id):
            raise TmpfsSecurityError("Invalid job_id format for tmpfs workspace")
        self.job_id = job_id
        self.base_dir = Path(base_dir)
        self.zero_fill = zero_fill
        self._nonce = uuid.uuid4().hex[:12]
        self._dir_name = f"job_{job_id}_{self._nonce}"
        self.root: Path = self.base_dir / self._dir_name
        self.input_dir: Path = self.root / "input"
        self.work_dir: Path = self.root / "work"
        self.output_dir: Path = self.root / "output"
        self._created = False
        self._cleaned = False

    def create(self) -> Self:
        """Create isolated workspace subdirectories with owner-only permissions."""
        self.base_dir.mkdir(parents=True, exist_ok=True)
        resolved_base = self.base_dir.resolve()
        candidate = (resolved_base / self._dir_name).resolve()
        _ensure_contained(candidate, resolved_base)
        self.root = candidate
        self.input_dir = self.root / "input"
        self.work_dir = self.root / "work"
        self.output_dir = self.root / "output"

        for sub in (self.root, self.input_dir, self.work_dir, self.output_dir):
            sub.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(sub, 0o700)
            except OSError:
                pass
        self._created = True
        self._cleaned = False
        return self

    def safe_path(self, relative_path: str | Path) -> Path:
        """Resolve a relative path strictly inside this job workspace."""
        rel = Path(relative_path)
        if rel.is_absolute():
            raise TmpfsSecurityError("Absolute paths are forbidden inside JobTempWorkspace")
        target = (self.root / rel).resolve()
        return _ensure_contained(target, self.root)

    def cleanup(self) -> TmpfsCleanupReport:
        """Zero-fill and delete all workspace files and directories."""
        if self._cleaned or not self._created:
            return TmpfsCleanupReport()
        report = secure_wipe_tree(self.root, self.base_dir, zero_fill=self.zero_fill)
        self._cleaned = True
        return report

    def __enter__(self) -> Self:
        return self.create()

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.cleanup()


def reap_stale_tmpfs_workspaces(
    base_dir: str | Path = DEFAULT_TMPFS_ROOT,
    *,
    max_age_seconds: int = DEFAULT_TMPFS_MAX_AGE_SECONDS,
    now_epoch: float | None = None,
    zero_fill: bool = True,
) -> TmpfsCleanupReport:
    """Sweep abandoned ``job_*`` tmpfs directories older than ``max_age_seconds``."""
    root = Path(base_dir)
    combined = TmpfsCleanupReport()
    if not root.exists() or not root.is_dir():
        return combined

    cutoff = (time.time() if now_epoch is None else now_epoch) - max_age_seconds
    resolved_root = root.resolve()

    for entry in resolved_root.iterdir():
        if not entry.name.startswith("job_"):
            continue
        try:
            stat = entry.lstat()
        except OSError as exc:
            combined.errors.append(f"lstat_failed:{type(exc).__name__}")
            continue

        if stat.st_mtime > cutoff:
            continue

        if entry.is_dir() or entry.is_symlink():
            sub = secure_wipe_tree(entry, resolved_root, zero_fill=zero_fill)
        else:
            bytes_zeroed = secure_wipe_file(entry, resolved_root, zero_fill=zero_fill)
            sub = TmpfsCleanupReport(files_shredded=1, bytes_zeroed=bytes_zeroed)

        combined.dirs_removed += sub.dirs_removed
        combined.files_shredded += sub.files_shredded
        combined.bytes_zeroed += sub.bytes_zeroed
        combined.errors.extend(sub.errors)

    return combined
