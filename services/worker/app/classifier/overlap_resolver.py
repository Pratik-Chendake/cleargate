"""Greedy interval overlap resolution prioritizing checksum-verified detectors."""

from __future__ import annotations

from collections.abc import Sequence

from app.detection.models import RawDetectionMatch


def _sort_key(match: RawDetectionMatch) -> tuple[int, int, int, float, int]:
    span_len = max(0, match.char_end - match.char_start)
    return (
        match.priority_tier,
        1 if match.has_checksum else 0,
        span_len,
        match.confidence,
        -match.char_start,
    )


def _spans_overlap(a: RawDetectionMatch, b: RawDetectionMatch) -> bool:
    if a.page_number != b.page_number:
        return False
    return max(a.char_start, b.char_start) < min(a.char_end, b.char_end)


def resolve_overlaps(matches: Sequence[RawDetectionMatch]) -> list[RawDetectionMatch]:
    """Select non-overlapping matches per page, prioritizing checksums & higher tiers."""
    if not matches:
        return []

    ranked = sorted(matches, key=_sort_key, reverse=True)
    accepted: list[RawDetectionMatch] = []

    for candidate in ranked:
        if candidate.char_end <= candidate.char_start:
            continue
        if any(_spans_overlap(candidate, chosen) for chosen in accepted):
            continue
        accepted.append(candidate)

    return sorted(accepted, key=lambda m: (m.page_number, m.char_start, m.char_end))
