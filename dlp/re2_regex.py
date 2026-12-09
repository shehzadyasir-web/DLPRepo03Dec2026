"""RE2-backed regex validation (linear time); falls back to safe_regex guards when RE2 unavailable."""
from __future__ import annotations

from .policy import PolicyError
from .safe_regex import validate_pattern as _fallback_validate


def validate_pattern(pattern: str) -> str:
    try:
        import re2 as _re2  # type: ignore
    except ImportError:
        return _fallback_validate(pattern)
    try:
        _re2.compile(pattern)
    except Exception as ex:  # noqa: BLE001
        raise PolicyError(f"pattern rejected: RE2 cannot compile ({ex})") from ex
    # Keep structural ReDoS guards for patterns RE2 accepts but policy still disallows.
    return _fallback_validate(pattern)


def compile_pattern(pattern: str):
    try:
        import re2 as _re2  # type: ignore
        return _re2.compile(pattern)
    except ImportError:
        from .safe_regex import compile_pattern as cp
        return cp(pattern)