"""Keyset cursor pagination helpers (zero-OFFSET scalable pagination)."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel

from app.core.errors import ValidationAppError


class CursorPayload(BaseModel):
    """Opaque keyset cursor payload."""

    ts: str
    id: str


class CursorPage[T](BaseModel):
    """Generic cursor-paginated response."""

    items: list[T]
    next_cursor: str | None = None


def encode_cursor(sort_ts: datetime | int | str, item_id: UUID | str) -> str:
    """Encode a keyset position as URL-safe base64 JSON without padding leaks."""
    ts_str = sort_ts.isoformat() if isinstance(sort_ts, datetime) else str(sort_ts)
    payload = {"ts": ts_str, "id": str(item_id)}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> CursorPayload:
    """Decode and validate an incoming keyset cursor."""
    if not cursor or len(cursor) > 512:
        raise ValidationAppError("Invalid pagination cursor", code="INVALID_CURSOR")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(decoded.decode("utf-8"))
        if not isinstance(data, dict) or "ts" not in data or "id" not in data:
            raise ValueError("Missing cursor keys")
        return CursorPayload(ts=str(data["ts"]), id=str(data["id"]))
    except Exception as exc:
        raise ValidationAppError("Malformed pagination cursor", code="INVALID_CURSOR") from exc


def paginate_keyset[T](
    items: Sequence[T],
    *,
    cursor: str | None,
    limit: int,
    key_fn: Callable[[T], tuple[Any, str]],
    descending: bool = True,
) -> tuple[list[T], str | None]:
    """Slice a sorted or sortable sequence using keyset cursor semantics.

    Returns (page_items, next_cursor).
    """
    sorted_items = sorted(items, key=lambda x: _normalize_key(key_fn(x)), reverse=descending)
    if cursor is not None:
        decoded = decode_cursor(cursor)
        sample_ts = key_fn(sorted_items[0])[0] if sorted_items else None
        cursor_ts: Any = decoded.ts
        if isinstance(sample_ts, int) and not isinstance(sample_ts, bool):
            try:
                cursor_ts = int(decoded.ts)
            except ValueError as exc:
                raise ValidationAppError("Invalid integer cursor", code="INVALID_CURSOR") from exc
        cursor_key = (cursor_ts, decoded.id)
        if descending:
            sorted_items = [
                item for item in sorted_items if _normalize_key(key_fn(item)) < cursor_key
            ]
        else:
            sorted_items = [
                item for item in sorted_items if _normalize_key(key_fn(item)) > cursor_key
            ]

    window = list(sorted_items[: limit + 1])
    has_more = len(window) > limit
    page = window[:limit]
    next_cursor: str | None = None
    if has_more and page:
        last_ts, last_id = key_fn(page[-1])
        next_cursor = encode_cursor(last_ts, last_id)
    return page, next_cursor


def _normalize_key(key: tuple[Any, str]) -> tuple[Any, str]:
    ts, item_id = key
    if isinstance(ts, int) and not isinstance(ts, bool):
        return ts, str(item_id)
    ts_str = ts.isoformat() if isinstance(ts, datetime) else str(ts)
    return ts_str, str(item_id)
