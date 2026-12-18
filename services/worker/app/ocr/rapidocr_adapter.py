"""RapidOCR ONNX CPU engine adapter (zero PyTorch/pickle, offline-capable)."""

from __future__ import annotations

import importlib.util
import logging
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import numpy as np
from PIL import Image
from pydantic import BaseModel, ConfigDict, Field

from app.ocr.engine import EngineUnavailableError, OCRExecutionError
from app.ocr.models import OCRDetection

logger = logging.getLogger(__name__)


class RapidOCRConfig(BaseModel):
    """Configuration for RapidOCR ONNX CPU execution."""

    model_config = ConfigDict(extra="forbid")

    model_dir: str | None = None
    det_model_path: str | None = None
    rec_model_path: str | None = None
    cls_model_path: str | None = None
    use_angle_cls: bool = False
    intra_op_num_threads: int = Field(default=4, ge=1, le=32)
    inter_op_num_threads: int = Field(default=1, ge=1, le=8)
    text_score: float = Field(default=0.1, ge=0.0, le=1.0)


def _normalize_quad(raw_box: Any) -> tuple[
    tuple[float, float],
    tuple[float, float],
    tuple[float, float],
    tuple[float, float],
]:
    """Normalize a 4-point polygon or [x0, y0, x1, y1] rect into a 4-point quad."""
    if isinstance(raw_box, (list, tuple)) and len(raw_box) == 4:
        first = raw_box[0]
        if isinstance(first, (int, float)):
            x0, y0, x1, y1 = (float(v) for v in raw_box)
            return ((x0, y0), (x1, y0), (x1, y1), (x0, y1))
        pts = tuple((float(pt[0]), float(pt[1])) for pt in raw_box)
        if len(pts) == 4:
            return (pts[0], pts[1], pts[2], pts[3])
    raise ValueError(f"Unsupported RapidOCR box structure: {type(raw_box).__name__}")


class RapidOCREngine:
    """CPU OCR engine backed by rapidocr-onnxruntime."""

    def __init__(
        self,
        config: RapidOCRConfig | None = None,
        *,
        runner: Callable[[np.ndarray], Any] | None = None,
    ) -> None:
        self._config = config or RapidOCRConfig()
        self._runner = runner
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        return "rapidocr"

    @property
    def source_tag(self) -> Literal["ocr_rapidocr", "ocr_tesseract"]:
        return "ocr_rapidocr"

    def is_available(self) -> bool:
        if self._runner is not None:
            return True
        return importlib.util.find_spec("rapidocr_onnxruntime") is not None

    def _build_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "intra_op_num_threads": self._config.intra_op_num_threads,
            "inter_op_num_threads": self._config.inter_op_num_threads,
            "use_angle_cls": self._config.use_angle_cls,
            "text_score": self._config.text_score,
        }
        model_dir = self._config.model_dir or os.environ.get("RAPIDOCR_MODEL_DIR")
        if model_dir:
            base = Path(model_dir)
            det_path = self._config.det_model_path or str(base / "ch_PP-OCRv4_det_infer.onnx")
            rec_path = self._config.rec_model_path or str(base / "ch_PP-OCRv4_rec_infer.onnx")
            cls_path = self._config.cls_model_path or str(base / "ch_ppocr_mobile_v2.0_cls_infer.onnx")
            if Path(det_path).is_file():
                kwargs["det_model_path"] = det_path
            if Path(rec_path).is_file():
                kwargs["rec_model_path"] = rec_path
            if Path(cls_path).is_file():
                kwargs["cls_model_path"] = cls_path
        else:
            if self._config.det_model_path:
                kwargs["det_model_path"] = self._config.det_model_path
            if self._config.rec_model_path:
                kwargs["rec_model_path"] = self._config.rec_model_path
            if self._config.cls_model_path:
                kwargs["cls_model_path"] = self._config.cls_model_path
        return kwargs

    def _get_runner(self) -> Callable[[np.ndarray], Any]:
        if self._runner is not None:
            return self._runner
        with self._lock:
            if self._runner is not None:
                return self._runner
            try:
                from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-untyped]
            except ImportError as exc:
                raise EngineUnavailableError(
                    "rapidocr-onnxruntime is not installed in this environment."
                ) from exc

            kwargs = self._build_kwargs()
            self._runner = RapidOCR(**kwargs)
            return self._runner

    def recognize(self, image: Image.Image, *, lang: str = "eng") -> list[OCRDetection]:
        """Execute RapidOCR ONNX inference on an RGB PIL image."""
        _ = lang  # RapidOCR model selection is determined by ONNX weights
        runner = self._get_runner()
        rgb = image.convert("RGB")
        # Convert RGB -> BGR ndarray matching standard OpenCV/RapidOCR input convention
        bgr_array = np.ascontiguousarray(np.asarray(rgb, dtype=np.uint8)[:, :, ::-1])

        try:
            raw_output = runner(bgr_array)
        except EngineUnavailableError:
            raise
        except Exception as exc:
            raise OCRExecutionError(f"RapidOCR inference failed: {type(exc).__name__}") from exc

        if isinstance(raw_output, tuple):
            items = raw_output[0]
        else:
            items = raw_output

        if not items:
            return []

        detections: list[OCRDetection] = []
        for entry in items:
            if not isinstance(entry, (list, tuple)) or len(entry) < 3:
                continue
            raw_box, raw_text, raw_score = entry[0], entry[1], entry[2]
            text = str(raw_text).strip()
            if not text:
                continue
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                score = 0.0
            score = max(0.0, min(1.0, score))
            quad = _normalize_quad(raw_box)
            detections.append(
                OCRDetection(
                    text=text,
                    confidence=round(score, 6),
                    quad=quad,
                    source="ocr_rapidocr",
                )
            )

        logger.info("ocr.rapidocr.done detections=%d", len(detections))
        return detections
