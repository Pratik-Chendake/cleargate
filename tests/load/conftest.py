"""Pytest configuration for performance and load tests.

Ensures `services/worker` is importable from repo root and provides a lightweight
statistical `benchmark` fallback only when `pytest-benchmark` is not installed.
"""

from __future__ import annotations

import importlib.util
import math
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[2] / "services" / "worker"
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))


class _FallbackBenchmark:
    """Minimal compatible stand-in when pytest-benchmark plugin is unavailable."""

    def __init__(self) -> None:
        self.stats: dict[str, float] = {}

    def __call__(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        result = func(*args, **kwargs)
        timings: list[float] = []
        t_start = time.perf_counter()
        rounds = 25
        for _ in range(rounds):
            t0 = time.perf_counter()
            result = func(*args, **kwargs)
            timings.append(time.perf_counter() - t0)
            if time.perf_counter() - t_start > 1.5 and len(timings) >= 5:
                break

        timings.sort()
        idx_95 = min(len(timings) - 1, max(0, math.ceil(0.95 * len(timings)) - 1))
        self.stats = {
            "rounds": float(len(timings)),
            "min": timings[0],
            "max": timings[-1],
            "mean": sum(timings) / len(timings),
            "p95": timings[idx_95],
        }
        return result


if importlib.util.find_spec("pytest_benchmark") is None:

    @pytest.fixture
    def benchmark() -> _FallbackBenchmark:
        return _FallbackBenchmark()
