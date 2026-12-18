"""End-to-end CPU OCR pipeline: triage -> safety/preprocess -> OCR -> inverse bbox -> review flags."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from PIL import Image

from app.ocr.engine import (
    EngineUnavailableError,
    OCREngine,
    OCRExecutionError,
    assemble_ocr_page_result,
)
from app.ocr.models import (
    LOW_CONFIDENCE_THRESHOLD,
    ImageSafetyConfig,
    OCRPageResult,
    PageTriageResult,
    PreprocessConfig,
)
from app.ocr.preprocess import preprocess_page_image
from app.ocr.rapidocr_adapter import RapidOCREngine
from app.ocr.tesseract_adapter import TesseractSubprocessEngine
from app.ocr.triage import TriageThresholds, render_pdf_page_to_pil, triage_pdf_document

logger = logging.getLogger(__name__)

EnginePreference = Literal["auto", "rapidocr", "tesseract"]


class OCRPipeline:
    """Orchestrates page triage, image preprocessing, CPU OCR, and <0.80 amber flagging."""

    def __init__(
        self,
        *,
        primary_engine: OCREngine | None = None,
        fallback_engine: OCREngine | None = None,
        safety_config: ImageSafetyConfig | None = None,
        preprocess_config: PreprocessConfig | None = None,
        triage_thresholds: TriageThresholds | None = None,
        confidence_threshold: float = LOW_CONFIDENCE_THRESHOLD,
        fallback_on_low_confidence: bool = True,
    ) -> None:
        self._primary: OCREngine = primary_engine or RapidOCREngine()
        self._fallback: OCREngine | None = (
            fallback_engine if fallback_engine is not None else TesseractSubprocessEngine()
        )
        self._safety_config = safety_config or ImageSafetyConfig()
        self._preprocess_config = preprocess_config or PreprocessConfig()
        self._triage_thresholds = triage_thresholds or TriageThresholds()
        self._confidence_threshold = confidence_threshold
        self._fallback_on_low_confidence = fallback_on_low_confidence

    def _select_engines(self, preference: EnginePreference) -> list[OCREngine]:
        candidates: list[OCREngine] = []
        if preference == "rapidocr":
            for eng in (self._primary, self._fallback):
                if eng is not None and eng.source_tag == "ocr_rapidocr":
                    candidates.append(eng)
        elif preference == "tesseract":
            for eng in (self._primary, self._fallback):
                if eng is not None and eng.source_tag == "ocr_tesseract":
                    candidates.append(eng)
        else:
            candidates.append(self._primary)
            if self._fallback is not None:
                candidates.append(self._fallback)

        available = [eng for eng in candidates if eng.is_available()]
        if not available:
            raise EngineUnavailableError(
                f"No available OCR engine for preference={preference!r}."
            )
        return available

    def process_image(
        self,
        source: bytes | bytearray | Path | str | Image.Image,
        *,
        page_number: int = 1,
        lang: str = "eng",
        preferred_engine: EnginePreference = "auto",
        forced_skew_deg: float | None = None,
    ) -> OCRPageResult:
        """Preprocess image safely, run CPU OCR, map coords to [0.0-1.0], and flag <0.80."""
        preprocessed = preprocess_page_image(
            source,
            safety=self._safety_config,
            config=self._preprocess_config,
            forced_skew_deg=forced_skew_deg,
        )

        engines = self._select_engines(preferred_engine)
        best_result: OCRPageResult | None = None
        last_error: Exception | None = None

        for idx, eng in enumerate(engines):
            try:
                detections = eng.recognize(preprocessed.image, lang=lang)
                result = assemble_ocr_page_result(
                    detections,
                    transform=preprocessed.transform,
                    page_number=page_number,
                    engine_source=eng.source_tag,
                    confidence_threshold=self._confidence_threshold,
                )
            except (EngineUnavailableError, OCRExecutionError) as exc:
                last_error = exc
                logger.warning(
                    "ocr.engine.failed page=%d engine=%s err=%s",
                    page_number,
                    eng.name,
                    type(exc).__name__,
                )
                continue

            if best_result is None or (
                result.spans
                and (
                    not best_result.spans
                    or result.mean_confidence > best_result.mean_confidence
                )
            ):
                best_result = result

            has_next = idx + 1 < len(engines)
            if not has_next:
                break

            needs_retry = (not result.spans) or (
                self._fallback_on_low_confidence
                and result.mean_confidence < self._confidence_threshold
            )
            if not needs_retry:
                break

        if best_result is None:
            raise OCRExecutionError(
                f"All OCR engines failed on page {page_number}: {last_error}"
            ) from last_error

        return best_result

    def triage_pdf(
        self,
        pdf_source: str | Path | bytes,
    ) -> list[PageTriageResult]:
        """Run page-level native vs OCR triage on a PDF document."""
        return triage_pdf_document(pdf_source, thresholds=self._triage_thresholds)

    def triage_and_process_pdf(
        self,
        pdf_source: str | Path | bytes,
        *,
        dpi: int = 200,
        lang: str = "eng",
        preferred_engine: EnginePreference = "auto",
    ) -> list[tuple[PageTriageResult, OCRPageResult | None]]:
        """Triage each PDF page and run OCR only on pages requiring OCR."""
        triage_results = self.triage_pdf(pdf_source)
        output: list[tuple[PageTriageResult, OCRPageResult | None]] = []

        for triage_res in triage_results:
            if not triage_res.needs_ocr:
                output.append((triage_res, None))
                continue
            rendered = render_pdf_page_to_pil(
                pdf_source,
                page_number=triage_res.page_number,
                dpi=dpi,
            )
            ocr_res = self.process_image(
                rendered,
                page_number=triage_res.page_number,
                lang=lang,
                preferred_engine=preferred_engine,
            )
            output.append((triage_res, ocr_res))

        return output
