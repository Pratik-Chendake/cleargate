"""Document category classifier for Indian & enterprise privacy workflows."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from app.detection.models import DocCategory


@dataclass(frozen=True, slots=True)
class DocCategoryResult:
    """Predicted document category with confidence and matched signal labels."""

    category: DocCategory
    confidence: float
    matched_signals: tuple[str, ...]


_CATEGORY_SIGNALS: Final[dict[DocCategory, tuple[tuple[re.Pattern[str], float, str], ...]]] = {
    DocCategory.KYC_IDENTITY: (
        (re.compile(r"\b(?:aadhaar|aadhar|uidai|e-aadhaar)\b|आधार", re.IGNORECASE), 3.0, "aadhaar_kw"),
        (re.compile(r"\b(?:permanent\s+account\s+number|income\s+tax\s+department)\b", re.IGNORECASE), 2.5, "pan_dept"),
        (re.compile(r"\b(?:kyc|know\s+your\s+customer|ovd|ckyc)\b", re.IGNORECASE), 2.5, "kyc_kw"),
        (re.compile(r"\b(?:passport\s+no|voter\s+id|epic\s+no|driving\s+licence)\b", re.IGNORECASE), 2.0, "id_doc_kw"),
        (re.compile(r"\b(?:date\s+of\s+birth|dob|gender|father'?s\s+name)\b", re.IGNORECASE), 1.2, "identity_fields"),
    ),
    DocCategory.GST_INVOICE: (
        (re.compile(r"\b(?:tax\s+invoice|gst\s+invoice|gstin|uin)\b", re.IGNORECASE), 3.0, "gst_invoice_kw"),
        (re.compile(r"\b(?:cgst|sgst|igst|utgst|hsn|sac\s+code)\b", re.IGNORECASE), 2.5, "gst_tax_kw"),
        (re.compile(r"\b(?:e-?way\s+bill|irn|ack\s+no|reverse\s+charge|place\s+of\s+supply)\b", re.IGNORECASE), 2.0, "gst_supply_kw"),
        (re.compile(r"\b(?:invoice\s+no|subtotal|grand\s+total|taxable\s+value)\b", re.IGNORECASE), 1.5, "invoice_totals"),
    ),
    DocCategory.RESUME_CV: (
        (re.compile(r"\b(?:curriculum\s+vitae|resume)\b", re.IGNORECASE), 3.0, "cv_header"),
        (re.compile(r"\b(?:work\s+experience|professional\s+experience|employment\s+history)\b", re.IGNORECASE), 2.5, "cv_exp"),
        (re.compile(r"\b(?:education|skills|certifications|projects|b\.?tech|m\.?tech|mba)\b", re.IGNORECASE), 1.5, "cv_edu_skills"),
        (re.compile(r"\b(?:notice\s+period|expected\s+ctc|current\s+ctc|linkedin\.com)\b", re.IGNORECASE), 2.0, "cv_india_hr"),
    ),
    DocCategory.LEGAL_CONTRACT: (
        (re.compile(r"\b(?:non-?disclosure\s+agreement|master\s+services?\s+agreement|memorandum\s+of\s+understanding)\b", re.IGNORECASE), 3.0, "legal_title"),
        (re.compile(r"\b(?:whereas|hereinafter|indemnify|indemnification|arbitration|jurisdiction)\b", re.IGNORECASE), 2.2, "legal_clauses"),
        (re.compile(r"\b(?:attorney-?client\s+privilege|without\s+prejudice|confidentiality|governing\s+law)\b", re.IGNORECASE), 2.5, "legal_privilege"),
        (re.compile(r"\b(?:witnesseth|executed\s+by|counterparts|force\s+majeure)\b", re.IGNORECASE), 1.8, "legal_boilerplate"),
    ),
    DocCategory.FINANCIAL_STATEMENT: (
        (re.compile(r"\b(?:bank\s+statement|account\s+statement|passbook|ledger)\b", re.IGNORECASE), 3.0, "bank_stmt_kw"),
        (re.compile(r"\b(?:opening\s+balance|closing\s+balance|debit|credit|narration)\b", re.IGNORECASE), 2.0, "stmt_cols"),
        (re.compile(r"\b(?:ifsc|neft|rtgs|imps|utr|rrn|cheque\s+no)\b", re.IGNORECASE), 2.0, "banking_rails"),
        (re.compile(r"\b(?:savings\s+account|current\s+account|a/c\s+no)\b", re.IGNORECASE), 2.2, "account_kw"),
    ),
}


def classify_document_category(text: str) -> DocCategoryResult:
    """Deterministically classify ``text`` into a ``DocCategory``."""
    if not text or not text.strip():
        return DocCategoryResult(
            category=DocCategory.GENERAL_DOCUMENT,
            confidence=0.50,
            matched_signals=(),
        )

    scores: dict[DocCategory, float] = {}
    signals: dict[DocCategory, list[str]] = {}

    for category, rules in _CATEGORY_SIGNALS.items():
        total = 0.0
        matched: list[str] = []
        for pattern, weight, label in rules:
            if pattern.search(text):
                total += weight
                matched.append(label)
        scores[category] = total
        signals[category] = matched

    best_category = max(scores, key=lambda cat: scores[cat])
    best_score = scores[best_category]
    if best_score < 2.0:
        return DocCategoryResult(
            category=DocCategory.GENERAL_DOCUMENT,
            confidence=0.60,
            matched_signals=tuple(signals[best_category]),
        )

    sorted_scores = sorted(scores.values(), reverse=True)
    second_score = sorted_scores[1] if len(sorted_scores) > 1 else 0.0
    margin = best_score - second_score
    conf = min(0.99, 0.65 + (best_score / 12.0) * 0.25 + (margin / 6.0) * 0.10)
    return DocCategoryResult(
        category=best_category,
        confidence=round(conf, 4),
        matched_signals=tuple(signals[best_category]),
    )
