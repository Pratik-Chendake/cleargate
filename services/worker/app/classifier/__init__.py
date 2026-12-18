"""Context classification, overlap resolution, and end-to-end detection pipeline."""

from app.classifier.context_scorer import score_and_filter_matches
from app.classifier.doc_category import DocCategoryResult, classify_document_category
from app.classifier.overlap_resolver import resolve_overlaps
from app.classifier.pipeline import (
    DetectionPipeline,
    DetectionPipelineResult,
    DetectionPolicyConfig,
)

__all__ = [
    "DetectionPipeline",
    "DetectionPipelineResult",
    "DetectionPolicyConfig",
    "DocCategoryResult",
    "classify_document_category",
    "resolve_overlaps",
    "score_and_filter_matches",
]
