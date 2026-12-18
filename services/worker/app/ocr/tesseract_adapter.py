"""Tesseract 5 subprocess CPU OCR adapter with strict TSV parsing.

Communicates over stdin/stdout with shell=False (zero shell injection, zero temp files).
"""

from __future__ import annotations

import csv
import io
import logging
import re
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Callable
from typing import Any, Literal

from PIL import Image
from pydantic import BaseModel, ConfigDict, Field

from app.ocr.engine import EngineUnavailableError, OCRExecutionError
from app.ocr.models import OCRDetection

logger = logging.getLogger(__name__)

_LANG_PATTERN = re.compile(r"^[A-Za-z0-9_+]{2,32}$")
_VERSION_PATTERN = re.compile(r"tesseract\s+v?(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)


class TesseractConfig(BaseModel):
    """Configuration for Tesseract 5 subprocess invocation."""

    model_config = ConfigDict(extra="forbid")

    tesseract_cmd: str | None = None
    oem: int = Field(default=1, ge=0, le=3)
    psm: int = Field(default=6, ge=0, le=13)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)
    granularity: Literal["line", "word"] = "line"
    line_confidence_agg: Literal["min", "weighted_mean"] = "min"
    require_major_version_5: bool = True
    omp_thread_limit: int = Field(default=1, ge=1, le=16)


def parse_tesseract_version(version_output: str) -> tuple[int, int, int] | None:
    """Extract (major, minor, patch) from `tesseract --version` stdout."""
    match = _VERSION_PATTERN.search(version_output or "")
    if not match:
        return None
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3) or 0),
    )


def parse_tesseract_tsv(
    tsv_text: str,
    *,
    granularity: Literal["line", "word"] = "line",
    line_confidence_agg: Literal["min", "weighted_mean"] = "min",
) -> list[OCRDetection]:
    """Parse Tesseract TSV output into pixel-space OCRDetection records."""
    if not tsv_text or not tsv_text.strip():
        return []

    reader = csv.DictReader(
        io.StringIO(tsv_text),
        delimiter="\t",
        quoting=csv.QUOTE_NONE,
    )

    words_by_line: dict[tuple[str, str, str, str], list[tuple[str, float, float, float, float, float]]] = defaultdict(list)
    word_detections: list[OCRDetection] = []

    for row in reader:
        text = (row.get("text") or "").strip()
        if not text:
            continue

        try:
            conf_raw = float(row.get("conf", "-1"))
        except (TypeError, ValueError):
            continue
        if conf_raw < 0.0:
            continue

        try:
            left = float(row["left"])
            top = float(row["top"])
            width = float(row["width"])
            height = float(row["height"])
        except (KeyError, TypeError, ValueError):
            continue

        if width <= 0.0 or height <= 0.0:
            continue

        conf_norm = max(0.0, min(1.0, conf_raw / 100.0))
        x0, y0, x1, y1 = left, top, left + width, top + height

        if granularity == "word":
            word_detections.append(
                OCRDetection(
                    text=text,
                    confidence=round(conf_norm, 6),
                    quad=((x0, y0), (x1, y0), (x1, y1), (x0, y1)),
                    source="ocr_tesseract",
                )
            )
        else:
            line_key = (
                str(row.get("page_num", "1")),
                str(row.get("block_num", "0")),
                str(row.get("par_num", "0")),
                str(row.get("line_num", "0")),
            )
            words_by_line[line_key].append((text, conf_norm, x0, y0, x1, y1))

    if granularity == "word":
        return word_detections

    line_detections: list[OCRDetection] = []
    for tokens in words_by_line.values():
        if not tokens:
            continue
        joined_text = " ".join(tok[0] for tok in tokens)
        x0 = min(tok[2] for tok in tokens)
        y0 = min(tok[3] for tok in tokens)
        x1 = max(tok[4] for tok in tokens)
        y1 = max(tok[5] for tok in tokens)

        if line_confidence_agg == "min":
            line_conf = min(tok[1] for tok in tokens)
        else:
            total_len = sum(max(1, len(tok[0])) for tok in tokens)
            line_conf = sum(tok[1] * max(1, len(tok[0])) for tok in tokens) / float(total_len)

        line_detections.append(
            OCRDetection(
                text=joined_text,
                confidence=round(max(0.0, min(1.0, line_conf)), 6),
                quad=((x0, y0), (x1, y0), (x1, y1), (x0, y1)),
                source="ocr_tesseract",
            )
        )

    return line_detections


class TesseractSubprocessEngine:
    """CPU OCR engine executing Tesseract 5 via subprocess.run(..., shell=False)."""

    def __init__(
        self,
        config: TesseractConfig | None = None,
        *,
        subprocess_runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    ) -> None:
        self._config = config or TesseractConfig()
        self._subprocess_run = subprocess_runner or subprocess.run
        self._cached_binary: str | None = None
        self._version_checked = False

    @property
    def name(self) -> str:
        return "tesseract"

    @property
    def source_tag(self) -> Literal["ocr_rapidocr", "ocr_tesseract"]:
        return "ocr_tesseract"

    def _resolve_binary(self) -> str | None:
        if self._cached_binary:
            return self._cached_binary
        if self._config.tesseract_cmd:
            from pathlib import Path

            resolved = shutil.which(self._config.tesseract_cmd)
            if resolved is None and Path(self._config.tesseract_cmd).is_file():
                resolved = self._config.tesseract_cmd
        else:
            resolved = shutil.which("tesseract")
        self._cached_binary = resolved
        return resolved

    def _ensure_ready(self) -> str:
        binary = self._resolve_binary()
        if not binary:
            if self._subprocess_run is not subprocess.run and self._config.tesseract_cmd:
                binary = self._config.tesseract_cmd
            else:
                raise EngineUnavailableError("tesseract binary not found on PATH.")

        if not self._version_checked:
            try:
                proc = self._subprocess_run(
                    [binary, "--version"],
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                    shell=False,
                )
            except OSError as exc:
                raise EngineUnavailableError(f"Failed to invoke tesseract: {exc}") from exc

            stdout_str = (
                proc.stdout.decode("utf-8", errors="replace")
                if isinstance(proc.stdout, (bytes, bytearray))
                else str(proc.stdout or "")
            )
            version = parse_tesseract_version(stdout_str)
            if self._config.require_major_version_5 and (version is None or version[0] < 5):
                raise EngineUnavailableError(
                    f"Tesseract >= 5 required; detected version={version!r}"
                )
            self._version_checked = True

        return binary

    def is_available(self) -> bool:
        try:
            self._ensure_ready()
            return True
        except EngineUnavailableError:
            return False

    def recognize(self, image: Image.Image, *, lang: str = "eng") -> list[OCRDetection]:
        """Run Tesseract 5 TSV OCR via stdin/stdout subprocess (zero temp files)."""
        if not _LANG_PATTERN.match(lang):
            raise ValueError(f"Invalid Tesseract language specifier: {lang!r}")

        binary = self._ensure_ready()

        png_buf = io.BytesIO()
        image.convert("RGB").save(png_buf, format="PNG")
        png_bytes = png_buf.getvalue()

        cmd = [
            binary,
            "stdin",
            "stdout",
            "-l",
            lang,
            "--oem",
            str(self._config.oem),
            "--psm",
            str(self._config.psm),
            "tsv",
        ]

        import os

        env: dict[str, Any] = dict(os.environ)
        env["OMP_THREAD_LIMIT"] = str(self._config.omp_thread_limit)

        try:
            proc = self._subprocess_run(
                cmd,
                input=png_bytes,
                capture_output=True,
                timeout=self._config.timeout_seconds,
                check=False,
                shell=False,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise OCRExecutionError(
                f"Tesseract timed out after {self._config.timeout_seconds}s"
            ) from exc
        except OSError as exc:
            raise OCRExecutionError(f"Tesseract subprocess OS error: {type(exc).__name__}") from exc

        if proc.returncode != 0:
            err_msg = (
                proc.stderr.decode("utf-8", errors="replace")
                if isinstance(proc.stderr, (bytes, bytearray))
                else str(proc.stderr or "")
            )
            raise OCRExecutionError(
                f"Tesseract exited with code {proc.returncode}: {err_msg[:200]}"
            )

        tsv_text = (
            proc.stdout.decode("utf-8", errors="replace")
            if isinstance(proc.stdout, (bytes, bytearray))
            else str(proc.stdout or "")
        )
        detections = parse_tesseract_tsv(
            tsv_text,
            granularity=self._config.granularity,
            line_confidence_agg=self._config.line_confidence_agg,
        )
        logger.info("ocr.tesseract.done detections=%d", len(detections))
        return detections
