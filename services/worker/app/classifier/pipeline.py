"""End-to-end worker PII detection, context classification, and zero-PII output pipeline."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.classifier.context_scorer import score_and_filter_matches
from app.classifier.doc_category import DocCategoryResult, classify_document_category
from app.classifier.overlap_resolver import resolve_overlaps
from app.detection.models import (
    BBoxNormalized,
    DetectedEntityCandidate,
    DocCategory,
    EntityType,
    NormalizedDocument,
    RawDetectionMatch,
    RedactionAction,
    SpanSource,
    TextSpan,
)
from app.detection.onnx_ner import (
    NullONNXDetector,
    ONNXDetector,
    predictions_to_raw_matches,
)
from app.detection.tier0_validators import (
    Tier0Detector,
    compute_value_hmac,
    mask_entity_value,
)

ActionLiteral = Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]

# Entities that must NEVER be pseudonymized (UIDAI & secret-hygiene invariants).
_FORBIDDEN_PSEUDONYM_TYPES: frozenset[str] = frozenset(
    {
        EntityType.AADHAAR.value,
        EntityType.API_KEY.value,
        EntityType.JWT.value,
        EntityType.CREDIT_CARD.value,
    }
)


@dataclass(frozen=True, slots=True)
class DetectionPolicyConfig:
    """Ephemeral detection & action-recommendation preferences for one job."""

    aadhaar_mode: Literal["mask_last4", "redact"] = "mask_last4"
    default_pii_action: ActionLiteral = "REDACT"
    action_overrides: dict[str, ActionLiteral] = field(default_factory=dict)
    onnx_labels: tuple[str, ...] | None = None
    low_confidence_threshold: float = 0.80


@dataclass(frozen=True, slots=True)
class DetectionPipelineResult:
    """Zero-PII detection output for a normalized document."""

    document_id: str
    doc_category: DocCategory
    category_confidence: float
    matched_signals: tuple[str, ...]
    candidates: list[DetectedEntityCandidate]


def _clamp01(val: float) -> float:
    return min(1.0, max(0.0, round(val, 6)))


def _map_match_to_span_geometry(
    match: RawDetectionMatch, spans: Sequence[Any]
) -> tuple[int, BBoxNormalized, float]:
    """Map character offsets to page_number, interpolated BBoxNormalized, and min span conf."""
    if not spans:
        return 1, BBoxNormalized(x0=0.0, y0=0.0, x1=1.0, y1=1.0), 1.0

    overlapping = [
        sp
        for sp in spans
        if max(int(sp.char_start), match.char_start)
        < min(int(sp.char_end), match.char_end)
    ]
    if not overlapping:
        # Fallback to nearest preceding span's page if offsets fall in synthetic gap
        prior = [sp for sp in spans if int(sp.char_start) <= match.char_start]
        page_num = int(prior[-1].page_number) if prior else int(spans[0].page_number)
        return page_num, BBoxNormalized(x0=0.0, y0=0.0, x1=1.0, y1=1.0), 1.0

    primary_page = int(overlapping[0].page_number)
    same_page_spans = [sp for sp in overlapping if int(sp.page_number) == primary_page]

    x0_vals: list[float] = []
    y0_vals: list[float] = []
    x1_vals: list[float] = []
    y1_vals: list[float] = []
    min_conf = 1.0

    for sp in same_page_spans:
        s_start = int(sp.char_start)
        s_end = int(sp.char_end)
        s_len = max(1, s_end - s_start)
        rel_start = max(0, match.char_start - s_start) / s_len
        rel_end = min(s_len, match.char_end - s_start) / s_len
        bx = sp.bbox
        bx0 = float(bx.x0)
        bx1 = float(bx.x1)
        bw = max(0.0, bx1 - bx0)

        x0_vals.append(_clamp01(bx0 + rel_start * bw))
        x1_vals.append(_clamp01(bx0 + rel_end * bw))
        y0_vals.append(_clamp01(float(bx.y0)))
        y1_vals.append(_clamp01(float(bx.y1)))
        min_conf = min(min_conf, float(sp.confidence))

    bbox = BBoxNormalized(
        x0=min(x0_vals),
        y0=min(y0_vals),
        x1=max(x1_vals),
        y1=max(y1_vals),
    )
    return primary_page, bbox, min_conf


def _recommend_action(
    entity_type: str, config: DetectionPolicyConfig
) -> ActionLiteral:
    etype = entity_type.upper()
    if etype in config.action_overrides:
        override = config.action_overrides[etype]
        if etype in _FORBIDDEN_PSEUDONYM_TYPES and override == "PSEUDONYMIZE":
            return "MASK_LAST4" if etype == EntityType.AADHAAR.value else "REDACT"
        return override

    if etype == EntityType.AADHAAR.value:
        return "MASK_LAST4" if config.aadhaar_mode == "mask_last4" else "REDACT"

    if etype in _FORBIDDEN_PSEUDONYM_TYPES:
        return "REDACT"

    return config.default_pii_action


class DetectionPipeline:
    """Orchestrates Tier-0 + offline ONNX NER + context classifier + zero-PII output."""

    def __init__(
        self,
        *,
        tier0_detector: Tier0Detector | None = None,
        onnx_detector: ONNXDetector | None = None,
        hmac_key: bytes | str | None = None,
        config: DetectionPolicyConfig | None = None,
    ) -> None:
        self._tier0 = tier0_detector or Tier0Detector()
        self._onnx: ONNXDetector = onnx_detector or NullONNXDetector()
        # Ephemeral per-instance random HMAC key when caller omits one; zero hardcoded secrets.
        if hmac_key is None:
            self._hmac_key: bytes | str = os.urandom(32)
        else:
            self._hmac_key = hmac_key
        self._config = config or DetectionPolicyConfig()

    def run(self, document: NormalizedDocument | Any) -> DetectionPipelineResult:
        """Detect, classify, resolve overlaps, and return zero-PII candidates."""
        full_text: str = document.full_text
        spans = getattr(document, "spans", ())
        doc_id = str(getattr(document, "document_id", "unknown"))

        cat_result: DocCategoryResult = classify_document_category(full_text)

        raw_matches: list[RawDetectionMatch] = self._tier0.scan(full_text)
        if self._onnx.is_available():
            ner_preds = self._onnx.predict(full_text, labels=self._config.onnx_labels)
            raw_matches.extend(predictions_to_raw_matches(ner_preds, full_text))

        filtered = score_and_filter_matches(
            full_text,
            raw_matches,
            doc_category=cat_result.category,
        )

        # Attach page numbers & geometry before greedy per-page overlap resolution.
        geometry_by_id: dict[int, tuple[BBoxNormalized, float]] = {}
        for match in filtered:
            page_num, bbox, span_conf = _map_match_to_span_geometry(match, spans)
            match.page_number = page_num
            if span_conf < self._config.low_confidence_threshold:
                match.requires_human_attention = True
                match.confidence = min(match.confidence, round(max(0.0, span_conf), 4))
            geometry_by_id[id(match)] = (bbox, span_conf)

        resolved = resolve_overlaps(filtered)

        candidates: list[DetectedEntityCandidate] = []
        for match in resolved:
            bbox, _ = geometry_by_id[id(match)]
            requires_attention = (
                match.requires_human_attention
                or match.confidence < self._config.low_confidence_threshold
                or (
                    match.detector_source.startswith("onnx_")
                    and match.confidence < 0.85
                )
            )
            candidates.append(
                DetectedEntityCandidate(
                    entity_type=match.entity_type,
                    detector_source=match.detector_source,
                    confidence=min(1.0, max(0.0, match.confidence)),
                    page_number=match.page_number,
                    char_start=match.char_start,
                    char_end=match.char_end,
                    bbox=bbox,
                    masked_preview=mask_entity_value(match.entity_type, match.raw_value),
                    value_hmac=compute_value_hmac(
                        match.entity_type, match.raw_value, self._hmac_key
                    ),
                    recommended_action=RedactionAction(
                        _recommend_action(match.entity_type, self._config)
                    ),
                    requires_human_attention=requires_attention,
                )
            )

        return DetectionPipelineResult(
            document_id=doc_id,
            doc_category=cat_result.category,
            category_confidence=cat_result.confidence,
            matched_signals=cat_result.matched_signals,
            candidates=candidates,
        )

    def detect_text(
        self, text: str, *, document_id: str = "inline-text"
    ) -> DetectionPipelineResult:
        """Convenience entrypoint for plain-text documents without pre-built spans."""
        span = TextSpan(
            page_number=1,
            text=text,
            char_start=0,
            char_end=len(text),
            bbox=BBoxNormalized(x0=0.0, y0=0.0, x1=1.0, y1=1.0),
            source=SpanSource.TXT,
            confidence=1.0,
        )
        doc = NormalizedDocument(
            document_id=document_id,
            mime_type="text/plain",
            page_count=1,
            full_text=text,
            spans=[span] if text else [],
            hidden_layers_found=[],
        )
        return self.run(doc)
