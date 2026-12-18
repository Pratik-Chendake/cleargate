"""Runtime performance configuration, ONNX session pooling, and memory guards for doc-worker.

All model artifacts must be local `.onnx` files verified by SHA-256 checksums.
Zero network downloads, zero pickle (`.pkl`/`.pt`) weights, and zero raw PII in telemetry.
"""

from __future__ import annotations

import contextlib
import ctypes
import gc
import hashlib
import io
import logging
import math
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from PIL import Image

_FORBIDDEN_MODEL_SUFFIXES = frozenset({".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".bin"})
_REMOTE_URI_PREFIXES = ("http://", "https://", "hf://", "s3://", "gs://", "ftp://")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


class PerfRuntimeError(RuntimeError):
    """Base error for doc-worker runtime performance and resource guards."""


class UnsafeModelFormatError(PerfRuntimeError):
    """Raised when a model path uses a forbidden format (e.g. .pkl/.pt) or remote URI."""


class ModelIntegrityError(PerfRuntimeError):
    """Raised when a local ONNX model file is missing or fails SHA-256 verification."""


class MemoryBudgetExceededError(PerfRuntimeError):
    """Raised fail-closed when RSS or raster allocation exceeds worker memory limits."""


@dataclass(frozen=True, slots=True)
class CpuThreadConfig:
    """Resolved CPU thread pinning parameters for ONNX Runtime and BLAS backends."""

    available_cpus: float
    intra_op_num_threads: int
    inter_op_num_threads: int
    omp_num_threads: int
    openblas_num_threads: int
    mkl_num_threads: int
    numexpr_num_threads: int


def detect_cgroup_cpu_limit() -> float:
    """Detect effective CPU core quota from Linux cgroups v2/v1, falling back to host CPUs."""
    host_cpus = float(os.cpu_count() or 1)

    # Linux cgroup v2: /sys/fs/cgroup/cpu.max -> "<quota> <period>" or "max <period>"
    cgroup_v2 = Path("/sys/fs/cgroup/cpu.max")
    try:
        if cgroup_v2.is_file():
            raw = cgroup_v2.read_text(encoding="ascii").strip().split()
            if len(raw) == 2 and raw[0] != "max":
                quota = int(raw[0])
                period = int(raw[1])
                if quota > 0 and period > 0:
                    return max(1.0, min(host_cpus, quota / period))
    except OSError:
        pass

    # Linux cgroup v1: cpu.cfs_quota_us / cpu.cfs_period_us
    quota_v1 = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    period_v1 = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    try:
        if quota_v1.is_file() and period_v1.is_file():
            quota = int(quota_v1.read_text(encoding="ascii").strip())
            period = int(period_v1.read_text(encoding="ascii").strip())
            if quota > 0 and period > 0:
                return max(1.0, min(host_cpus, quota / period))
    except OSError:
        pass

    return host_cpus


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(1, val)


def compute_cpu_thread_config(
    *,
    available_cpus: float | None = None,
    max_intra_threads: int = 4,
    max_inter_threads: int = 1,
) -> CpuThreadConfig:
    """Compute balanced CPU thread counts avoiding OpenMP/ORT oversubscription."""
    detected = available_cpus if available_cpus is not None else detect_cgroup_cpu_limit()
    detected = max(1.0, float(detected))
    capped_intra = max(1, min(math.floor(detected), max_intra_threads))

    intra_threads = _parse_positive_int_env("WORKER_ORT_INTRA_THREADS", capped_intra)
    inter_threads = _parse_positive_int_env("WORKER_ORT_INTER_THREADS", max(1, max_inter_threads))

    return CpuThreadConfig(
        available_cpus=detected,
        intra_op_num_threads=intra_threads,
        inter_op_num_threads=inter_threads,
        omp_num_threads=intra_threads,
        openblas_num_threads=1,
        mkl_num_threads=1,
        numexpr_num_threads=1,
    )


def apply_cpu_thread_pinning(
    config: CpuThreadConfig | None = None,
    *,
    overwrite_env: bool = False,
) -> CpuThreadConfig:
    """Pin BLAS/OpenMP/ORT environment variables before importing numeric/ONNX kernels."""
    resolved = config or compute_cpu_thread_config()
    env_map = {
        "OMP_NUM_THREADS": str(resolved.omp_num_threads),
        "OPENBLAS_NUM_THREADS": str(resolved.openblas_num_threads),
        "MKL_NUM_THREADS": str(resolved.mkl_num_threads),
        "NUMEXPR_NUM_THREADS": str(resolved.numexpr_num_threads),
        "OMP_WAIT_POLICY": "PASSIVE",
    }
    for key, value in env_map.items():
        if overwrite_env or key not in os.environ:
            os.environ[key] = value
    return resolved


@dataclass(frozen=True, slots=True)
class OnnxModelSpec:
    """Descriptor for an offline SHA-256 pinned ONNX model artifact."""

    model_name: str
    relative_path: str
    sha256: str
    intra_op_num_threads: int | None = None
    inter_op_num_threads: int | None = None
    enable_mem_pattern: bool = True
    enable_cpu_mem_arena: bool = True


@dataclass(frozen=True, slots=True)
class OnnxPoolStats:
    """Runtime cache telemetry for the warm ONNX session pool."""

    hits: int
    misses: int
    warmups: int
    active_sessions: int
    total_load_ms: float


SessionFactory = Callable[[Path, dict[str, Any]], Any]


def _default_onnx_session_factory(model_path: Path, options: dict[str, Any]) -> Any:
    """Create a CPU-only ONNX Runtime InferenceSession with strict memory/thread options."""
    import onnxruntime as ort  # Lazy import so worker tests run without GPU/ORT binaries

    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = int(options["intra_op_num_threads"])
    sess_opts.inter_op_num_threads = int(options["inter_op_num_threads"])
    sess_opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess_opts.enable_mem_pattern = bool(options["enable_mem_pattern"])
    sess_opts.enable_cpu_mem_arena = bool(options["enable_cpu_mem_arena"])
    return ort.InferenceSession(
        str(model_path),
        sess_options=sess_opts,
        providers=["CPUExecutionProvider"],
    )


class OnnxSessionPool:
    """Thread-safe warm singleton session pool for offline SHA-pinned ONNX models."""

    def __init__(
        self,
        model_dir: str | Path | None = None,
        *,
        thread_config: CpuThreadConfig | None = None,
        session_factory: SessionFactory | None = None,
    ) -> None:
        raw_dir = model_dir or os.getenv("MODEL_DIR") or "/app/models"
        self._model_dir = Path(raw_dir).resolve()
        self._thread_config = thread_config or apply_cpu_thread_pinning()
        self._session_factory = session_factory or _default_onnx_session_factory
        self._lock = threading.RLock()
        self._sessions: dict[tuple[str, str], Any] = {}
        self._hits = 0
        self._misses = 0
        self._warmups = 0
        self._total_load_ms = 0.0

    @property
    def model_dir(self) -> Path:
        return self._model_dir

    @property
    def thread_config(self) -> CpuThreadConfig:
        return self._thread_config

    def verify_model_artifact(self, spec: OnnxModelSpec) -> Path:
        """Validate path safety, extension allowlist (.onnx), and SHA-256 digest."""
        rel_lower = spec.relative_path.strip().lower()
        if rel_lower.startswith(_REMOTE_URI_PREFIXES):
            raise UnsafeModelFormatError(
                f"Remote model URIs are forbidden in zero-egress worker: {spec.model_name}"
            )

        rel_path = Path(spec.relative_path)
        if rel_path.is_absolute():
            raise UnsafeModelFormatError(
                f"Absolute model path rejected; specify path relative to MODEL_DIR: {spec.model_name}"
            )

        suffix = rel_path.suffix.lower()
        if suffix in _FORBIDDEN_MODEL_SUFFIXES or suffix != ".onnx":
            raise UnsafeModelFormatError(
                f"Unsafe or unsupported model format '{suffix}' for {spec.model_name}; only .onnx is allowed"
            )

        expected_sha = spec.sha256.strip().lower()
        if not _SHA256_HEX_RE.match(expected_sha):
            raise ModelIntegrityError(
                f"Invalid SHA-256 pin for {spec.model_name}; expected 64 lowercase hex characters"
            )

        resolved = (self._model_dir / rel_path).resolve()
        try:
            resolved.relative_to(self._model_dir)
        except ValueError as exc:
            raise UnsafeModelFormatError(
                f"Model path escapes MODEL_DIR boundary: {spec.model_name}"
            ) from exc

        if not resolved.is_file():
            raise ModelIntegrityError(
                f"Offline ONNX artifact missing at {resolved} for {spec.model_name}"
            )

        digest = hashlib.sha256()
        with resolved.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        actual_sha = digest.hexdigest()
        if actual_sha != expected_sha:
            raise ModelIntegrityError(
                f"SHA-256 mismatch for {spec.model_name}: expected {expected_sha}, got {actual_sha}"
            )

        return resolved

    def get_session(self, spec: OnnxModelSpec) -> Any:
        """Return a cached warm ONNX session or verify and load it once under lock."""
        cache_key = (spec.model_name, spec.sha256.strip().lower())
        with self._lock:
            existing = self._sessions.get(cache_key)
            if existing is not None:
                self._hits += 1
                return existing

            started = time.perf_counter()
            model_path = self.verify_model_artifact(spec)
            options = {
                "intra_op_num_threads": spec.intra_op_num_threads
                or self._thread_config.intra_op_num_threads,
                "inter_op_num_threads": spec.inter_op_num_threads
                or self._thread_config.inter_op_num_threads,
                "enable_mem_pattern": spec.enable_mem_pattern,
                "enable_cpu_mem_arena": spec.enable_cpu_mem_arena,
            }
            session = self._session_factory(model_path, options)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self._sessions[cache_key] = session
            self._misses += 1
            self._total_load_ms += elapsed_ms
            return session

    def warmup(self, specs: Iterable[OnnxModelSpec]) -> dict[str, float]:
        """Pre-load a list of SHA-pinned ONNX models and return per-model load time (ms)."""
        timings: dict[str, float] = {}
        for spec in specs:
            t0 = time.perf_counter()
            self.get_session(spec)
            timings[spec.model_name] = round((time.perf_counter() - t0) * 1000.0, 3)
            with self._lock:
                self._warmups += 1
        return timings

    def evict(self, model_name: str) -> int:
        """Evict cached sessions matching model_name and return count removed."""
        with self._lock:
            keys = [k for k in self._sessions if k[0] == model_name]
            for key in keys:
                del self._sessions[key]
            return len(keys)

    def clear(self) -> None:
        """Clear all cached ONNX sessions."""
        with self._lock:
            self._sessions.clear()

    def stats(self) -> OnnxPoolStats:
        """Return thread-safe pool cache statistics."""
        with self._lock:
            return OnnxPoolStats(
                hits=self._hits,
                misses=self._misses,
                warmups=self._warmups,
                active_sessions=len(self._sessions),
                total_load_ms=round(self._total_load_ms, 3),
            )


_SINGLETON_LOCK = threading.RLock()
_SINGLETON_POOL: OnnxSessionPool | None = None


def get_onnx_session_pool(
    model_dir: str | Path | None = None,
    *,
    reset: bool = False,
    session_factory: SessionFactory | None = None,
) -> OnnxSessionPool:
    """Return process-wide singleton OnnxSessionPool (recreated only when reset=True)."""
    global _SINGLETON_POOL
    with _SINGLETON_LOCK:
        if _SINGLETON_POOL is None or reset:
            _SINGLETON_POOL = OnnxSessionPool(
                model_dir=model_dir,
                session_factory=session_factory,
            )
        return _SINGLETON_POOL


class CompressionFormat(str, Enum):
    """Supported 300-DPI PDF embedded raster encoding strategies."""

    CCITT_G4 = "CCITT_G4"
    PNG_FLATE = "PNG_FLATE"
    FLATE_GRAY = "FLATE_GRAY"
    JPEG_DCT = "JPEG_DCT"


@dataclass(frozen=True, slots=True)
class PageImageProfile:
    """Structural characteristics of a 300-DPI rendered page bitmap."""

    width_px: int
    height_px: int
    mode: Literal["1", "L", "RGB", "RGBA"]
    dpi: int = 300
    is_bilevel: bool = False
    has_photographs: bool = False
    has_redaction_boxes: bool = True
    prefer_lossless: bool = False
    unique_colors_sample: int | None = None


@dataclass(frozen=True, slots=True)
class CompressionDecision:
    """Deterministic compression choice for 300-DPI PDF raster burn-in."""

    format: CompressionFormat
    pdf_filter: str
    pillow_format: str
    target_mode: str
    jpeg_quality: int | None
    jpeg_subsampling: str | None
    compress_level: int | None
    reason: str


def compute_300dpi_dimensions(
    page_width_pt: float,
    page_height_pt: float,
    *,
    dpi: int = 300,
    max_pixels: int = 40_000_000,
) -> tuple[int, int]:
    """Convert PDF points (1/72 in) to pixel dimensions capped safely under max_pixels."""
    if page_width_pt <= 0 or page_height_pt <= 0:
        raise ValueError("PDF page dimensions must be positive")
    if dpi < 72 or dpi > 1200:
        raise ValueError("DPI must be between 72 and 1200")

    scale = dpi / 72.0
    width_px = max(1, round(page_width_pt * scale))
    height_px = max(1, round(page_height_pt * scale))
    total_px = width_px * height_px
    if total_px > max_pixels:
        shrink = math.sqrt(max_pixels / total_px)
        width_px = max(1, math.floor(width_px * shrink))
        height_px = max(1, math.floor(height_px * shrink))
    return width_px, height_px


def classify_pil_image(
    image: Image.Image,
    *,
    has_redaction_boxes: bool = True,
    prefer_lossless: bool = False,
    dpi: int = 300,
) -> PageImageProfile:
    """Inspect a Pillow image quickly using a downsampled probe to classify page content."""
    mode = image.mode if image.mode in {"1", "L", "RGB", "RGBA"} else "RGB"
    probe = image.copy()
    probe.thumbnail((256, 256))

    is_bilevel = mode == "1"
    has_photographs = False
    unique_count: int | None = None

    if mode == "1":
        unique_count = 2
    else:
        rgb_probe = probe.convert("RGB")
        # Fast color count check capped at 512 colors
        colors = rgb_probe.getcolors(maxcolors=512)
        if colors is None:
            unique_count = 513
            has_photographs = True
        else:
            unique_count = len(colors)
            if unique_count <= 2:
                is_bilevel = True
            elif unique_count > 64:
                # Check whether RGB channels actually diverge (true color vs grayscale)
                r, g, b = rgb_probe.split()
                diff_rg = sum(abs(a - c) for a, c in zip(r.getdata(), g.getdata()))
                diff_gb = sum(abs(a - c) for a, c in zip(g.getdata(), b.getdata()))
                avg_chroma = (diff_rg + diff_gb) / max(1, rgb_probe.width * rgb_probe.height * 2)
                if avg_chroma > 4.0 or unique_count > 192:
                    has_photographs = True

    return PageImageProfile(
        width_px=image.width,
        height_px=image.height,
        mode=mode,  # type: ignore[arg-type]
        dpi=dpi,
        is_bilevel=is_bilevel,
        has_photographs=has_photographs,
        has_redaction_boxes=has_redaction_boxes,
        prefer_lossless=prefer_lossless,
        unique_colors_sample=unique_count,
    )


def select_300dpi_compression(profile: PageImageProfile) -> CompressionDecision:
    """Select optimal PDF image filter (CCITT G4 / Flate PNG / JPEG DCT) for 300-DPI pages."""
    if profile.mode == "1" or (profile.is_bilevel and not profile.prefer_lossless):
        return CompressionDecision(
            format=CompressionFormat.CCITT_G4,
            pdf_filter="CCITTFaxDecode",
            pillow_format="TIFF",
            target_mode="1",
            jpeg_quality=None,
            jpeg_subsampling=None,
            compress_level=None,
            reason="Bi-level 300-DPI page uses lossless CCITT Group 4 (~10x smaller than PNG)",
        )

    if profile.prefer_lossless:
        target = "L" if profile.mode in {"1", "L"} else "RGB"
        return CompressionDecision(
            format=CompressionFormat.PNG_FLATE,
            pdf_filter="FlateDecode",
            pillow_format="PNG",
            target_mode=target,
            jpeg_quality=None,
            jpeg_subsampling=None,
            compress_level=6,
            reason="Lossless archival policy requires FlateDecode/PNG without DCT quantization",
        )

    if profile.mode == "L" and not profile.has_photographs:
        return CompressionDecision(
            format=CompressionFormat.FLATE_GRAY,
            pdf_filter="FlateDecode",
            pillow_format="PNG",
            target_mode="L",
            jpeg_quality=None,
            jpeg_subsampling=None,
            compress_level=6,
            reason="Crisp grayscale text/line-art preserved losslessly via FlateDecode",
        )

    if not profile.has_photographs and (
        profile.unique_colors_sample is not None and profile.unique_colors_sample <= 48
    ):
        return CompressionDecision(
            format=CompressionFormat.PNG_FLATE,
            pdf_filter="FlateDecode",
            pillow_format="PNG",
            target_mode="RGB",
            jpeg_quality=None,
            jpeg_subsampling=None,
            compress_level=6,
            reason="Low-palette vector/text burn-in uses FlateDecode to avoid JPEG edge ringing",
        )

    subsampling = "4:4:4" if profile.has_redaction_boxes else "4:2:0"
    return CompressionDecision(
        format=CompressionFormat.JPEG_DCT,
        pdf_filter="DCTDecode",
        pillow_format="JPEG",
        target_mode="L" if profile.mode == "L" else "RGB",
        jpeg_quality=85,
        jpeg_subsampling=subsampling,
        compress_level=None,
        reason=(
            "Color/photographic 300-DPI scan uses JPEG DCT q=85 with 4:4:4 chroma preservation "
            "around redaction boxes"
            if profile.has_redaction_boxes
            else "Color/photographic 300-DPI scan uses compact JPEG DCT q=85 (4:2:0)"
        ),
    )


def estimate_raster_bytes(width_px: int, height_px: int, decision: CompressionDecision) -> int:
    """Estimate compressed embedded stream size in bytes for sizing/budget checks."""
    pixels = max(1, width_px * height_px)
    if decision.format is CompressionFormat.CCITT_G4:
        return max(1024, int(pixels * 0.015))
    if decision.format is CompressionFormat.FLATE_GRAY:
        return max(2048, int(pixels * 0.14))
    if decision.format is CompressionFormat.PNG_FLATE:
        channels = 1 if decision.target_mode == "L" else 3
        return max(4096, int(pixels * channels * 0.12))
    # JPEG_DCT q=85
    bpp = 0.25 if decision.target_mode == "L" else (0.55 if decision.jpeg_subsampling == "4:4:4" else 0.35)
    return max(4096, int(pixels * bpp))


def encode_300dpi_image(image: Image.Image, decision: CompressionDecision) -> bytes:
    """Encode a Pillow image according to the selected CompressionDecision."""
    buf = io.BytesIO()
    prepared = image.convert(decision.target_mode)
    if decision.format is CompressionFormat.CCITT_G4:
        try:
            prepared.save(
                buf,
                format="TIFF",
                compression="group4",
                dpi=(300, 300),
            )
            return buf.getvalue()
        except OSError:
            # Fallback to 1-bit PNG Flate if host libtiff lacks CCITT Group 4 encoder
            buf = io.BytesIO()
            prepared.save(buf, format="PNG", optimize=True, compress_level=6, dpi=(300, 300))
            return buf.getvalue()

    if decision.format in {CompressionFormat.PNG_FLATE, CompressionFormat.FLATE_GRAY}:
        prepared.save(
            buf,
            format="PNG",
            optimize=True,
            compress_level=decision.compress_level or 6,
            dpi=(300, 300),
        )
        return buf.getvalue()

    save_kwargs: dict[str, Any] = {
        "format": "JPEG",
        "quality": decision.jpeg_quality or 85,
        "optimize": True,
        "dpi": (300, 300),
    }
    if decision.target_mode == "RGB" and decision.jpeg_subsampling:
        save_kwargs["subsampling"] = 0 if decision.jpeg_subsampling == "4:4:4" else 2
    prepared.save(buf, **save_kwargs)
    return buf.getvalue()


@dataclass(frozen=True, slots=True)
class MemoryBudgetConfig:
    """Configuration for fail-closed worker RSS and raster allocation guards."""

    max_rss_mb: int = 1536
    soft_rss_ratio: float = 0.75
    max_page_pixels: int = 40_000_000
    max_batch_pixels: int = 200_000_000

    @classmethod
    def from_env(cls) -> MemoryBudgetConfig:
        max_rss = _parse_positive_int_env("WORKER_MAX_RSS_MB", 1536)
        max_page_px = _parse_positive_int_env("WORKER_MAX_PAGE_PIXELS", 40_000_000)
        max_batch_px = _parse_positive_int_env("WORKER_MAX_BATCH_PIXELS", 200_000_000)
        raw_ratio = os.getenv("WORKER_SOFT_RSS_RATIO", "0.75").strip()
        try:
            ratio = float(raw_ratio)
        except ValueError:
            ratio = 0.75
        ratio = min(0.95, max(0.30, ratio))
        return cls(
            max_rss_mb=max_rss,
            soft_rss_ratio=ratio,
            max_page_pixels=max_page_px,
            max_batch_pixels=max_batch_px,
        )


@dataclass(frozen=True, slots=True)
class MemorySnapshot:
    """Point-in-time memory consumption snapshot (zero PII)."""

    rss_mb: float
    budget_mb: float
    utilization_ratio: float
    soft_limit_triggered: bool
    cgroup_limit_mb: float | None


@dataclass(frozen=True, slots=True)
class StageTelemetry:
    """Stage execution timing and memory delta telemetry."""

    stage_name: str
    duration_ms: float
    rss_before_mb: float
    rss_after_mb: float
    delta_mb: float


def get_cgroup_memory_limit_bytes() -> int | None:
    """Return container memory hard limit in bytes from Linux cgroup v2/v1 if bounded."""
    v2 = Path("/sys/fs/cgroup/memory.max")
    try:
        if v2.is_file():
            raw = v2.read_text(encoding="ascii").strip()
            if raw != "max":
                val = int(raw)
                if 0 < val < (1 << 50):
                    return val
    except OSError:
        pass

    v1 = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    try:
        if v1.is_file():
            val = int(v1.read_text(encoding="ascii").strip())
            if 0 < val < (1 << 50):
                return val
    except OSError:
        pass

    return None


def get_process_rss_bytes() -> int:
    """Read current process resident set size (RSS) in bytes across Linux and Windows."""
    # Linux /proc/self/statm: second field is resident pages
    statm = Path("/proc/self/statm")
    try:
        if statm.is_file():
            parts = statm.read_text(encoding="ascii").split()
            if len(parts) >= 2:
                sysconf_fn = getattr(os, "sysconf", None)
                if callable(sysconf_fn):
                    return int(parts[1]) * int(sysconf_fn("SC_PAGE_SIZE"))
    except (OSError, ValueError, AttributeError):
        pass

    if sys.platform == "win32":
        try:
            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
        except (OSError, AttributeError):
            logging.getLogger(__name__).debug("win32_process_memory_probe_failed")

    try:
        import psutil  # Optional fallback

        return int(psutil.Process().memory_info().rss)
    except (ImportError, OSError):
        return 0


class MemoryBudgetGuard:
    """Enforces soft GC watermarks and fail-closed hard memory/pixel ceilings."""

    def __init__(
        self,
        config: MemoryBudgetConfig | None = None,
        *,
        rss_reader: Callable[[], int] | None = None,
        cgroup_limit_reader: Callable[[], int | None] | None = None,
    ) -> None:
        self._config = config or MemoryBudgetConfig.from_env()
        self._rss_reader = rss_reader or get_process_rss_bytes
        self._cgroup_limit_reader = cgroup_limit_reader or get_cgroup_memory_limit_bytes

    @property
    def config(self) -> MemoryBudgetConfig:
        return self._config

    def effective_budget_mb(self) -> tuple[float, float | None]:
        """Return (effective_hard_limit_mb, cgroup_limit_mb)."""
        cgroup_bytes = self._cgroup_limit_reader()
        if cgroup_bytes is not None and cgroup_bytes > 0:
            cgroup_mb = cgroup_bytes / (1024 * 1024)
            # Keep 10% headroom beneath container hard OOM-killer ceiling
            return min(float(self._config.max_rss_mb), cgroup_mb * 0.90), round(cgroup_mb, 2)
        return float(self._config.max_rss_mb), None

    def check_rss(
        self,
        context: str = "",
        *,
        force_gc_on_soft: bool = True,
        session_pool: OnnxSessionPool | None = None,
    ) -> MemorySnapshot:
        """Verify RSS stays below budget; trigger GC on soft watermark and fail closed on ceiling."""
        budget_mb, cgroup_mb = self.effective_budget_mb()
        rss_mb = self._rss_reader() / (1024 * 1024)
        ratio = rss_mb / max(1.0, budget_mb)
        soft_triggered = ratio >= self._config.soft_rss_ratio

        if soft_triggered and force_gc_on_soft:
            gc.collect()
            rss_mb = self._rss_reader() / (1024 * 1024)
            ratio = rss_mb / max(1.0, budget_mb)

        if rss_mb > budget_mb and session_pool is not None:
            session_pool.clear()
            gc.collect()
            rss_mb = self._rss_reader() / (1024 * 1024)
            ratio = rss_mb / max(1.0, budget_mb)

        if rss_mb > budget_mb:
            label = f" during {context}" if context else ""
            raise MemoryBudgetExceededError(
                f"Worker RSS {rss_mb:.1f} MB exceeded budget {budget_mb:.1f} MB{label}"
            )

        return MemorySnapshot(
            rss_mb=round(rss_mb, 2),
            budget_mb=round(budget_mb, 2),
            utilization_ratio=round(ratio, 4),
            soft_limit_triggered=soft_triggered,
            cgroup_limit_mb=cgroup_mb,
        )

    def check_raster_allocation(
        self,
        width_px: int,
        height_px: int,
        *,
        cumulative_pixels: int = 0,
    ) -> int:
        """Fail closed before allocating an oversized 300-DPI bitmap or multi-page batch."""
        if width_px <= 0 or height_px <= 0:
            raise ValueError("Raster pixel dimensions must be positive")
        page_pixels = width_px * height_px
        if page_pixels > self._config.max_page_pixels:
            raise MemoryBudgetExceededError(
                f"Page raster {width_px}x{height_px} ({page_pixels} px) exceeds "
                f"max_page_pixels={self._config.max_page_pixels}"
            )
        new_total = cumulative_pixels + page_pixels
        if new_total > self._config.max_batch_pixels:
            raise MemoryBudgetExceededError(
                f"Cumulative batch pixels {new_total} exceeds "
                f"max_batch_pixels={self._config.max_batch_pixels}"
            )
        return new_total

    @contextlib.contextmanager
    def track_stage(
        self,
        stage_name: str,
        *,
        session_pool: OnnxSessionPool | None = None,
    ) -> Iterator[list[StageTelemetry]]:
        """Measure stage wall time and RSS delta while guarding budget before & after."""
        before = self.check_rss(f"pre:{stage_name}", session_pool=session_pool)
        t0 = time.perf_counter()
        result_box: list[StageTelemetry] = []
        try:
            yield result_box
        finally:
            after = self.check_rss(f"post:{stage_name}", session_pool=session_pool)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            result_box.append(
                StageTelemetry(
                    stage_name=stage_name,
                    duration_ms=round(elapsed_ms, 3),
                    rss_before_mb=before.rss_mb,
                    rss_after_mb=after.rss_mb,
                    delta_mb=round(after.rss_mb - before.rss_mb, 2),
                )
            )
