"""Deterministic plain-text redactor and masker.

Applies character-offset redaction, UIDAI ``XXXX XXXX 1234`` Aadhaar masking,
and pseudonym replacement in reverse offset order with leak-proof overlap
merging and zero raw PII logging.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .models import (
    ForensicRedactionError,
    TextRedactionSpan,
    TxtRedactionOptions,
    TxtRedactionResult,
    coerce_text_span,
    normalize_uidai_mask,
)

logger = logging.getLogger("doc_worker.redaction.txt_redactor")

_ACTION_PRIORITY: dict[str, int] = {
    "REDACT": 3,
    "MASK_LAST4": 2,
    "PSEUDONYMIZE": 1,
    "IGNORE": 0,
}

_TRAILING_4_DIGITS_RE = re.compile(r"(\d{4})\s*$")


def _mask_generic_last4(raw_segment: str) -> str:
    """Mask all but the last 4 characters when length permits; otherwise redact."""
    stripped = raw_segment.strip()
    if len(stripped) <= 4:
        return "[MASKED]"
    prefix_len = len(stripped) - 4
    return ("*" * prefix_len) + stripped[-4:]


def _resolve_replacement(
    raw_segment: str,
    span: TextRedactionSpan,
    options: TxtRedactionOptions,
) -> str:
    entity_upper = span.entity_type.upper()

    if entity_upper == "AADHAAR":
        if span.action == "MASK_LAST4" and options.aadhaar_mode == "mask_last4":
            if span.masked_replacement:
                return normalize_uidai_mask(span.masked_replacement)
            digits_only = re.sub(r"\D", "", raw_segment)
            if len(digits_only) >= 4:
                return f"XXXX XXXX {digits_only[-4:]}"
            return "[AADHAAR REDACTED]"
        if options.burn_labels:
            return span.label_text or "[AADHAAR REDACTED]"
        return options.redaction_fallback

    if span.action == "MASK_LAST4":
        if span.masked_replacement:
            return span.masked_replacement
        return _mask_generic_last4(raw_segment)

    if span.action == "PSEUDONYMIZE":
        if span.pseudonym:
            return span.pseudonym
        if span.masked_replacement:
            return span.masked_replacement
        return f"[{entity_upper}_PSEUDO]"

    # REDACT
    if options.burn_labels:
        return span.label_text or f"[{entity_upper} REDACTED]"
    return options.redaction_fallback


def _merge_overlapping_spans(
    spans: Sequence[TextRedactionSpan],
) -> list[TextRedactionSpan]:
    """Resolve overlapping spans deterministically without leaving raw fragments."""
    if not spans:
        return []

    ordered = sorted(
        spans,
        key=lambda s: (
            s.char_start,
            -s.char_end,
            -_ACTION_PRIORITY.get(s.action, 0),
            s.entity_type,
        ),
    )

    merged: list[TextRedactionSpan] = [ordered[0]]
    for current in ordered[1:]:
        prev = merged[-1]
        if current.char_start >= prev.char_end:
            merged.append(current)
            continue

        # Exact identical span: keep higher-priority action.
        if current.char_start == prev.char_start and current.char_end == prev.char_end:
            if _ACTION_PRIORITY.get(current.action, 0) > _ACTION_PRIORITY.get(prev.action, 0):
                merged[-1] = current
            continue

        # Nested span completely inside prev with same or lower priority: prev covers it.
        if current.char_end <= prev.char_end and (
            _ACTION_PRIORITY.get(prev.action, 0) >= _ACTION_PRIORITY.get(current.action, 0)
        ):
            continue

        # Partial overlap or higher-priority inner span: widen to union and escalate to REDACT
        # so no partial character slice can leak between boundaries.
        merged_end = max(prev.char_end, current.char_end)
        winning_entity = (
            prev.entity_type
            if _ACTION_PRIORITY.get(prev.action, 0) >= _ACTION_PRIORITY.get(current.action, 0)
            else current.entity_type
        )
        merged[-1] = TextRedactionSpan(
            char_start=prev.char_start,
            char_end=merged_end,
            entity_type=winning_entity,
            action="REDACT",
            label_text=f"[{winning_entity.upper()} REDACTED]",
            confidence=max(prev.confidence, current.confidence),
        )

    return merged


class TxtForensicRedactor:
    """Deterministic plain-text redactor and masker."""

    def redact_text(
        self,
        text: str,
        spans: Sequence[TextRedactionSpan | Mapping[str, Any] | Any],
        options: TxtRedactionOptions | None = None,
    ) -> TxtRedactionResult:
        """Apply deterministic offset redactions/masks to ``text``."""
        opts = options or TxtRedactionOptions()
        coerced = [coerce_text_span(s) for s in spans]

        text_len = len(text)
        for span in coerced:
            if span.char_end > text_len:
                raise ForensicRedactionError(
                    f"Span end {span.char_end} exceeds text length {text_len}"
                )

        active_spans = [s for s in coerced if s.action != "IGNORE"]
        ignored_count = len(coerced) - len(active_spans)

        resolved_spans = _merge_overlapping_spans(active_spans)

        entity_counter: Counter[str] = Counter()
        for span in resolved_spans:
            entity_counter[span.entity_type] += 1

        # Apply replacements in reverse offset order so earlier indices stay valid.
        output = text
        for span in sorted(
            resolved_spans,
            key=lambda s: (s.char_start, s.char_end),
            reverse=True,
        ):
            raw_segment = output[span.char_start : span.char_end]
            replacement = _resolve_replacement(raw_segment, span, opts)
            output = output[: span.char_start] + replacement + output[span.char_end :]

        output_sha256 = hashlib.sha256(output.encode(opts.encoding)).hexdigest()
        logger.info(
            "txt_redacted applied=%d ignored=%d sha256=%s",
            len(resolved_spans),
            ignored_count,
            output_sha256,
        )

        return TxtRedactionResult(
            output_path=None,
            output_sha256=output_sha256,
            redacted_text=output,
            applied_count=len(resolved_spans),
            ignored_count=ignored_count,
            entity_counts=dict(sorted(entity_counter.items())),
        )

    def redact_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        spans: Sequence[TextRedactionSpan | Mapping[str, Any] | Any],
        options: TxtRedactionOptions | None = None,
    ) -> TxtRedactionResult:
        """Read ``input_path``, apply deterministic redactions, and write ``output_path``."""
        opts = options or TxtRedactionOptions()
        src_path = Path(input_path)
        dst_path = Path(output_path)

        if not src_path.is_file():
            raise ForensicRedactionError(f"Input TXT file does not exist: {src_path}")

        raw_text = src_path.read_text(encoding=opts.encoding)
        result = self.redact_text(raw_text, spans=spans, options=opts)

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".redacted-",
            suffix=".txt",
            dir=str(dst_path.parent),
        )
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            tmp_path.write_text(result.redacted_text, encoding=opts.encoding)
            os.replace(tmp_path, dst_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        file_sha256 = hashlib.sha256(dst_path.read_bytes()).hexdigest()
        return result.model_copy(
            update={
                "output_path": str(dst_path),
                "output_sha256": file_sha256,
            }
        )


def redact_text(
    text: str,
    spans: Sequence[TextRedactionSpan | Mapping[str, Any] | Any],
    options: TxtRedactionOptions | None = None,
) -> TxtRedactionResult:
    """Convenience wrapper around :meth:`TxtForensicRedactor.redact_text`."""
    return TxtForensicRedactor().redact_text(text=text, spans=spans, options=options)


def redact_txt_file(
    input_path: str | Path,
    output_path: str | Path,
    spans: Sequence[TextRedactionSpan | Mapping[str, Any] | Any],
    options: TxtRedactionOptions | None = None,
) -> TxtRedactionResult:
    """Convenience wrapper around :meth:`TxtForensicRedactor.redact_file`."""
    return TxtForensicRedactor().redact_file(
        input_path=input_path,
        output_path=output_path,
        spans=spans,
        options=options,
    )
