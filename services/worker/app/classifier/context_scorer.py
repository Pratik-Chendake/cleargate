"""Context-aware label proximity scoring and look-alike suppression.

Handles:
- Positive label proximity boosting (e.g. "Aadhaar:", "PAN:", "GSTIN:", "IFSC:").
- 12-digit UTR / RRN / NEFT / IMPS / Invoice look-alike suppression for AADHAAR.
- Alpha-only IFSC suppression without IFSC/bank context.
- Unknown-handle UPI VPA suppression without UPI context.
- Software version / RFC look-alike suppression for IPv4 addresses.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from app.detection.models import DocCategory, EntityType, RawDetectionMatch

_POSITIVE_CONTEXT_PATTERNS: Final[dict[str, re.Pattern[str]]] = {
    EntityType.AADHAAR.value: re.compile(
        r"\b(?:aadhaar|aadhar|uidai|uid|e-?aadhaar|aadhaar\s*no|enrolment)\b|आधार",
        re.IGNORECASE,
    ),
    EntityType.PAN.value: re.compile(
        r"\b(?:pan|p\.a\.n\.?|permanent\s+account|income\s+tax)\b|पैन",
        re.IGNORECASE,
    ),
    EntityType.GSTIN.value: re.compile(
        r"\b(?:gstin|gst\s*in|gst\s*no|gst\s*number|tax\s*invoice|supplier\s*gst)\b",
        re.IGNORECASE,
    ),
    EntityType.IFSC.value: re.compile(
        r"\b(?:ifsc|ifs\s*code|rtgs|neft|imps|branch\s*code|bank\s*code)\b",
        re.IGNORECASE,
    ),
    EntityType.UPI_VPA.value: re.compile(
        r"\b(?:upi|vpa|virtual\s+payment|gpay|google\s+pay|phonepe|paytm|bhim|collect)\b",
        re.IGNORECASE,
    ),
    EntityType.IN_MOBILE.value: re.compile(
        r"\b(?:mobile|mob|phone|ph|tel|telephone|contact|whatsapp|call|cell)\b|मोबाइल",
        re.IGNORECASE,
    ),
    EntityType.CREDIT_CARD.value: re.compile(
        r"\b(?:card|credit\s*card|debit\s*card|visa|mastercard|rupay|amex|pan\s*card\s*no)\b",
        re.IGNORECASE,
    ),
    EntityType.EMAIL.value: re.compile(
        r"\b(?:e-?mail|mail\s*id|contact\s*email)\b",
        re.IGNORECASE,
    ),
    EntityType.API_KEY.value: re.compile(
        r"\b(?:api[_\s-]*key|secret|token|bearer|authorization|credential)\b",
        re.IGNORECASE,
    ),
    EntityType.JWT.value: re.compile(
        r"\b(?:jwt|bearer|token|authorization|id_token|access_token)\b",
        re.IGNORECASE,
    ),
}

# Negative 12-digit look-alike labels (bank UTR, RRN, NEFT/RTGS/IMPS ref, invoice/eway/IRN)
_UTR_NEGATIVE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:utr|utr\s*no|rrn|imps|neft|rtgs|txn|transaction\s*(?:id|no|ref)|"
    r"ref(?:erence)?\s*(?:no|id|num)|bank\s*ref|cheque\s*no|chq|"
    r"challan|ack(?:nowledgement)?\s*no|invoice\s*(?:no|id)|"
    r"e-?way\s*bill|ewb|irn|po\s*no|order\s*(?:id|no)|arn|crn)\b",
    re.IGNORECASE,
)

# Negative IPv4 software version / RFC / spec context
_IP_NEGATIVE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:version|ver\.?|release|build|sdk|rfc|schema|semver|node|python)\s*[:=#]?\s*$",
    re.IGNORECASE,
)


def _extract_window(
    text: str, start: int, end: int, before: int = 72, after: int = 24
) -> tuple[str, str]:
    left = text[max(0, start - before) : start]
    # Keep right-hand lookahead tight and on the same line to avoid bleeding into the next field's label
    right_raw = text[end : min(len(text), end + after)]
    right = right_raw.split("\n", 1)[0]
    return left, f"{left} {right}"


def _last_match_end(pattern: re.Pattern[str], text: str) -> int:
    last_end = -1
    for m in pattern.finditer(text):
        last_end = m.end()
    return last_end


def score_and_filter_matches(
    text: str,
    matches: Sequence[RawDetectionMatch],
    *,
    doc_category: DocCategory = DocCategory.GENERAL_DOCUMENT,
) -> list[RawDetectionMatch]:
    """Apply label proximity scoring and false-positive/UTR suppression."""
    kept: list[RawDetectionMatch] = []

    for match in matches:
        left_win, full_win = _extract_window(text, match.char_start, match.char_end)
        pos_pat = _POSITIVE_CONTEXT_PATTERNS.get(match.entity_type)
        has_pos_label = bool(pos_pat and pos_pat.search(full_win))

        # 1. 12-digit UTR look-alike suppression for AADHAAR
        if match.entity_type == EntityType.AADHAAR.value:
            neg_pos = _last_match_end(_UTR_NEGATIVE_PATTERN, left_win)
            pos_pos = _last_match_end(pos_pat, left_win) if pos_pat else -1
            # Suppress if a UTR/banking-ref label precedes the number more closely
            # than any Aadhaar label (or when UTR label appears without Aadhaar label).
            if neg_pos >= 0 and neg_pos > pos_pos:
                continue
            if _UTR_NEGATIVE_PATTERN.search(full_win) and not has_pos_label:
                continue

        # 2. Alpha-only IFSC requires explicit IFSC/bank context
        if (
            match.entity_type == EntityType.IFSC.value
            and match.metadata.get("alpha_only_branch") is True
            and not has_pos_label
        ):
            continue

        # 3. Unknown-handle UPI VPA requires explicit UPI context
        if (
            match.entity_type == EntityType.UPI_VPA.value
            and match.metadata.get("known_psp_handle") is False
            and not has_pos_label
        ):
            continue

        # 4. Software version look-alike suppression for IPv4
        if match.entity_type == EntityType.IP_ADDRESS.value and _IP_NEGATIVE_PATTERN.search(
            left_win
        ):
            continue

        # 5. Apply label proximity & document-category boost
        conf = match.confidence
        if has_pos_label:
            if match.entity_type == EntityType.IFSC.value and match.metadata.get(
                "alpha_only_branch"
            ):
                conf = max(conf, 0.92)
            elif match.entity_type == EntityType.UPI_VPA.value and not match.metadata.get(
                "known_psp_handle"
            ):
                conf = max(conf, 0.90)
            else:
                conf = min(0.99, conf + 0.05)

        if (
            doc_category == DocCategory.KYC_IDENTITY
            and match.entity_type
            in {EntityType.AADHAAR.value, EntityType.PAN.value, EntityType.DATE_OF_BIRTH.value}
        ) or (
            doc_category == DocCategory.GST_INVOICE
            and match.entity_type in {EntityType.GSTIN.value, EntityType.IFSC.value}
        ):
            conf = min(0.99, conf + 0.02)

        match.confidence = round(conf, 4)
        match.metadata["positive_label_nearby"] = has_pos_label
        if match.confidence < 0.80:
            match.requires_human_attention = True
        kept.append(match)

    return kept
