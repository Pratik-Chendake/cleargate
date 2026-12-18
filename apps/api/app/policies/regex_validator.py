"""ReDoS-safe custom regex validator using regex AST inspection + bounded probe."""

from __future__ import annotations

import re
import time
from typing import Any

from app.core.errors import ValidationAppError

try:  # Python 3.11+
    import re._constants as _re_constants  # type: ignore[import-not-found]
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_constants as _re_constants  # type: ignore[no-redef]
    import sre_parse as _re_parser  # type: ignore[no-redef]

MAX_REGEX_LENGTH = 256
MAX_REPEAT_BOUND = 100
MAX_GROUP_COUNT = 16
MAX_PROBE_MS = 5.0

_REPEAT_OPS = {
    getattr(_re_constants, "MAX_REPEAT", None),
    getattr(_re_constants, "MIN_REPEAT", None),
}
_SUBPATTERN_OP = getattr(_re_constants, "SUBPATTERN", None)
_BRANCH_OP = getattr(_re_constants, "BRANCH", None)
_GROUPREF_OP = getattr(_re_constants, "GROUPREF", None)
_ASSERT_OPS = {
    getattr(_re_constants, "ASSERT", None),
    getattr(_re_constants, "ASSERT_NOT", None),
}


def validate_safe_regex(pattern: str) -> re.Pattern[str]:
    """Compile and verify a custom regex is bounded and free of ReDoS structures."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValidationAppError("Custom regex must be a non-empty string", code="UNSAFE_REGEX")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValidationAppError(
            f"Custom regex exceeds maximum length of {MAX_REGEX_LENGTH}",
            code="UNSAFE_REGEX",
        )

    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValidationAppError(f"Invalid regular expression: {exc}", code="INVALID_REGEX") from exc

    if compiled.groups > MAX_GROUP_COUNT:
        raise ValidationAppError(
            f"Custom regex exceeds maximum group count ({MAX_GROUP_COUNT})",
            code="UNSAFE_REGEX",
        )

    if compiled.search("") is not None:
        raise ValidationAppError(
            "Custom regex must not match an empty string",
            code="UNSAFE_REGEX",
        )

    try:
        parsed = _re_parser.parse(pattern)
        _inspect_ast(parsed, inside_repeat=False)
    except ValidationAppError:
        raise
    except Exception as exc:
        raise ValidationAppError(
            f"Unable to safely parse regex AST: {exc}", code="UNSAFE_REGEX"
        ) from exc

    # Bounded adversarial timing probe against common backtracking triggers
    probes = (
        "a" * 32 + "!",
        "0" * 32 + "!",
        "A1 " * 16 + "!",
    )
    for sample in probes:
        start = time.perf_counter()
        compiled.search(sample)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if elapsed_ms > MAX_PROBE_MS:
            raise ValidationAppError(
                "Custom regex exceeded execution time budget on adversarial probe",
                code="UNSAFE_REGEX",
            )

    return compiled


def _inspect_ast(nodes: Any, *, inside_repeat: bool) -> None:
    """Recursively check regex AST for nested quantifiers, backrefs, and huge bounds."""
    for op, av in nodes:
        if op == _GROUPREF_OP:
            raise ValidationAppError(
                "Backreferences are not allowed in custom regexes",
                code="UNSAFE_REGEX",
            )
        if op in _ASSERT_OPS:
            raise ValidationAppError(
                "Lookahead/lookbehind assertions are not allowed in custom regexes",
                code="UNSAFE_REGEX",
            )
        if op in _REPEAT_OPS:
            min_rep, max_rep, sub_nodes = av
            if inside_repeat:
                raise ValidationAppError(
                    "Nested quantifiers are forbidden (ReDoS risk)",
                    code="UNSAFE_REGEX",
                )
            if min_rep > MAX_REPEAT_BOUND or (
                max_rep != _re_constants.MAXREPEAT and max_rep > MAX_REPEAT_BOUND
            ):
                raise ValidationAppError(
                    f"Quantifier bound exceeds maximum of {MAX_REPEAT_BOUND}",
                    code="UNSAFE_REGEX",
                )
            _inspect_ast(sub_nodes, inside_repeat=True)
        elif op == _SUBPATTERN_OP:
            # av is (group, add_flags, del_flags, sub_nodes) in Python 3.12+
            sub_nodes = av[-1]
            _inspect_ast(sub_nodes, inside_repeat=inside_repeat)
        elif op == _BRANCH_OP:
            if inside_repeat:
                raise ValidationAppError(
                    "Alternation inside a quantified group is forbidden (ReDoS risk)",
                    code="UNSAFE_REGEX",
                )
            _, branches = av
            for branch in branches:
                _inspect_ast(branch, inside_repeat=inside_repeat)
