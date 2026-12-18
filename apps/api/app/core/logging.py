"""Structured JSON logging with root PII scrubber processor."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from collections.abc import MutableMapping
from datetime import UTC, datetime
from typing import Any

try:
    import structlog

    _HAS_STRUCTLOG = True
except ImportError:  # pragma: no cover - fallback when structlog is absent
    structlog = None  # type: ignore[assignment]
    _HAS_STRUCTLOG = False

_request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "request_id", default=None
)
_org_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("org_id", default=None)
_actor_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "actor_id", default=None
)

SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "api_key",
        "private_key",
        "raw_text",
        "raw_value",
        "raw_pii",
        "pii_value",
        "aadhaar",
        "aadhaar_number",
        "pan",
        "pan_number",
        "gstin",
        "credit_card",
        "card_number",
        "cvv",
        "email",
        "phone",
        "mobile",
        "full_text",
        "plain_text",
        "plaintext",
        "text_snippet",
    }
)

# Ordered from more specific tokens/credentials to generic digit patterns.
# GSTIN MUST precede PAN because a 15-char GSTIN embeds a 10-char PAN at chars 2..12.
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("BEARER", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GSTIN", re.compile(r"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("AADHAAR", re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("MOBILE_IN", re.compile(r"(?<!\d)(?:\+91[\s-]?|0)?[6-9][0-9]{9}(?!\d)")),
    ("CARD", re.compile(r"\b(?:[0-9]{4}[\s-]?){3}[0-9]{4}\b")),
)


def scrub_pii_string(value: str) -> str:
    """Scrub potential raw PII or credentials from arbitrary log strings."""
    scrubbed = value
    for label, pattern in _PII_PATTERNS:
        scrubbed = pattern.sub(f"[PII_SCRUBBED:{label}]", scrubbed)
    return scrubbed


def scrub_pii_value(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively scrub sensitive fields and PII patterns from nested structures."""
    if key_hint is not None:
        normalized_key = key_hint.strip().lower().replace("-", "_")
        if normalized_key in SENSITIVE_KEY_NAMES:
            return "[REDACTED]"

    if isinstance(value, str):
        return scrub_pii_string(value)
    if isinstance(value, dict):
        return {str(k): scrub_pii_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_pii_value(item) for item in value]
    if isinstance(value, tuple):
        return [scrub_pii_value(item) for item in value]
    return value


def pii_scrubber_processor(
    logger: Any, method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Structlog processor enforcing zero raw PII in logs."""
    cleaned: dict[str, Any] = {}
    for k, v in event_dict.items():
        cleaned[k] = scrub_pii_value(v, key_hint=str(k))

    req_id = _request_id_var.get()
    if req_id and "request_id" not in cleaned:
        cleaned["request_id"] = req_id
    org_id = _org_id_var.get()
    if org_id and "org_id" not in cleaned:
        cleaned["org_id"] = org_id
    actor_id = _actor_id_var.get()
    if actor_id and "actor_id" not in cleaned:
        cleaned["actor_id"] = actor_id
    return cleaned


def bind_request_context(
    *,
    request_id: str | None = None,
    org_id: str | None = None,
    actor_id: str | None = None,
) -> None:
    """Bind request-scoped identifiers into contextvars for automatic log correlation."""
    if request_id is not None:
        _request_id_var.set(request_id)
    if org_id is not None:
        _org_id_var.set(org_id)
    if actor_id is not None:
        _actor_id_var.set(actor_id)


def clear_request_context() -> None:
    """Reset contextvars at the end of a request."""
    _request_id_var.set(None)
    _org_id_var.set(None)
    _actor_id_var.set(None)


class _FallbackJsonLogger:
    """Minimal structlog-compatible logger used if structlog package is unavailable."""

    def __init__(self, name: str) -> None:
        self._logger = logging.getLogger(name)

    def _emit(self, level: int, event: str, **kwargs: Any) -> None:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": logging.getLevelName(level).lower(),
            "logger": self._logger.name,
            "event": event,
            **kwargs,
        }
        cleaned = pii_scrubber_processor(self._logger, logging.getLevelName(level), payload)
        self._logger.log(level, json.dumps(cleaned, default=str, ensure_ascii=True))

    def debug(self, event: str, **kwargs: Any) -> None:
        self._emit(logging.DEBUG, event, **kwargs)

    def info(self, event: str, **kwargs: Any) -> None:
        self._emit(logging.INFO, event, **kwargs)

    def warning(self, event: str, **kwargs: Any) -> None:
        self._emit(logging.WARNING, event, **kwargs)

    def error(self, event: str, **kwargs: Any) -> None:
        self._emit(logging.ERROR, event, **kwargs)


def configure_logging(*, level: int = logging.INFO) -> None:
    """Configure JSON structured logging with the root PII scrubber."""
    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        root_logger.addHandler(handler)

    if _HAS_STRUCTLOG and structlog is not None:
        structlog.configure(
            processors=[
                structlog.contextvars.merge_contextvars,
                structlog.processors.add_log_level,
                structlog.processors.TimeStamper(fmt="iso", utc=True),
                pii_scrubber_processor,
                structlog.processors.format_exc_info,
                structlog.processors.JSONRenderer(),
            ],
            wrapper_class=structlog.make_filtering_bound_logger(level),
            logger_factory=structlog.stdlib.LoggerFactory(),
            cache_logger_on_first_use=True,
        )


def get_logger(name: str) -> Any:
    """Return a structured logger with root PII scrubbing enabled."""
    if _HAS_STRUCTLOG and structlog is not None:
        return structlog.get_logger(name)
    return _FallbackJsonLogger(name)
