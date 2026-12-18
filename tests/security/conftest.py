"""Shared fixtures and synthetic test helpers for the security test suite."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
API_ROOT = REPO_ROOT / "apps" / "api"
WORKER_ROOT = REPO_ROOT / "services" / "worker"
WEB_ROOT = REPO_ROOT / "apps" / "web"
CONTRACTS_ROOT = REPO_ROOT / "contracts"


def verhoeff_checksum(num_str: str) -> str:
    """Compute a valid Verhoeff D5 check digit for synthetic Aadhaar test fixtures."""
    d_table = (
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
        (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
        (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
        (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
        (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
        (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
        (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
        (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
        (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
    )
    p_table = (
        (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
        (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
        (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
        (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
        (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
        (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
        (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
    )
    inv_table = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

    c = 0
    for idx, ch in enumerate(reversed(num_str)):
        c = d_table[c][p_table[(idx + 1) % 8][int(ch)]]
    return str(inv_table[c])


def make_synthetic_aadhaar(prefix11: str = "23415678901") -> str:
    """Return a 100% synthetic Verhoeff-valid 12-digit Aadhaar starting 2-9."""
    assert len(prefix11) == 11 and prefix11[0] in "23456789"
    return prefix11 + verhoeff_checksum(prefix11)


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def synthetic_pii_samples() -> dict[str, str]:
    """Deterministic 100% synthetic Indian PII & secret samples for negative testing."""
    aadhaar_digits = make_synthetic_aadhaar("29990000111")
    return {
        "aadhaar_compact": aadhaar_digits,
        "aadhaar_spaced": f"{aadhaar_digits[:4]} {aadhaar_digits[4:8]} {aadhaar_digits[8:]}",
        "pan": "ABCDE1234F",
        "gstin": "27ABCDE1234F1Z5",
        "mobile": "+91 9876543210",
        "email": "synth.applicant@example.in",
        "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aF8xMjM0NTYifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "aws_key": "AKIAIOSFODNN7EXAMPLE",
    }


def ensure_sys_path(path: Path) -> None:
    """Insert a workspace package root onto sys.path if not already present."""
    path_str = str(path)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)


def database_url_configured() -> str | None:
    return os.environ.get("DATABASE_URL") or None
