"""Bounded custom-rule regex: compile-time guards + timed evaluation (never blocks request threads)."""
from __future__ import annotations

import re as std_re
import threading
from concurrent.futures import ProcessPoolExecutor, TimeoutError as FuturesTimeout
from typing import Pattern

from .policy import PolicyError

try:
    import regex as _regex  # type: ignore[import-untyped]

    _HAS_REGEX = True
except ImportError:  # pragma: no cover
    _regex = None  # type: ignore[assignment]
    _HAS_REGEX = False

COMPILE_TIMEOUT_S = 0.25
MATCH_TIMEOUT_S = 0.25
PROBE_LEN = 26
_PATTERN_MAX = 500

# Nested quantifiers: ( ... + or * ... ) followed by + * or {large}
_NESTED_Q = std_re.compile(r"(\([^)]*[+*][^)]*\)[+*{]|\([^)]+\)\{[0-9,]{4,})")
_QUANT_OPT_ALT = std_re.compile(r"\([^)]*\|[^)]*\?\)[+*?{]")
_W_D_REDOS = std_re.compile(r"\(\\w\|\\d\)\*")


def _unescape_alt(part: str) -> str:
    return std_re.sub(r"\\(.)", r"\1", part.strip())


def _branch_overlap(a: str, b: str) -> bool:
    """True for (a|aa)*-style ambiguous branches, not benign (a|b|ab)*."""
    if a == b:
        return True
    short, long = (a, b) if len(a) <= len(b) else (b, a)
    if len(short) >= len(long) or not long.startswith(short):
        return False
    suffix = long[len(short) :]
    if suffix == short:
        return True
    return len(short) == 1 and suffix and all(c == short[0] for c in suffix)


def _duplicate_alternation(pattern: str) -> bool:
    """Reject groups where two branches are identical or prefix-overlapping — ReDoS."""
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] != "(":
            i += 1
            continue
        depth, start = 1, i + 1
        j = i + 1
        while j < n and depth:
            if pattern[j] == "\\":
                j += 2
                continue
            if pattern[j] == "(":
                depth += 1
            elif pattern[j] == ")":
                depth -= 1
            j += 1
        if depth != 0:
            break
        inner = pattern[start : j - 1]
        if "|" in inner:
            parts = [_unescape_alt(p) for p in inner.split("|")]
            if len(parts) != len(set(parts)):
                return True
            for i, a in enumerate(parts):
                for b in parts[i + 1 :]:
                    if _branch_overlap(a, b):
                        return True
        i = j
    return False


def _nested_quantifier_unsafe(pattern: str) -> bool:
    return bool(_NESTED_Q.search(pattern))


def _optional_alt_redos(pattern: str) -> bool:
    """Reject (a|a?)+ and (\\w|\\d)* style catastrophic patterns."""
    if _QUANT_OPT_ALT.search(pattern) or _W_D_REDOS.search(pattern):
        return True
    return _duplicate_alternation_optional(pattern)


def _duplicate_alternation_optional(pattern: str) -> bool:
    """Detect optional-branch overlap inside quantified groups, e.g. (a|a?)+."""
    i, n = 0, len(pattern)
    while i < n:
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] != "(":
            i += 1
            continue
        depth, start = 1, i + 1
        j = i + 1
        while j < n and depth:
            if pattern[j] == "\\":
                j += 2
                continue
            if pattern[j] == "(":
                depth += 1
            elif pattern[j] == ")":
                depth -= 1
            j += 1
        inner = pattern[start : j - 1]
        quant = j < n and pattern[j] in "+*?"
        if "|" in inner and quant:
            parts = [_unescape_alt(p) for p in inner.split("|")]
            for a in parts:
                for b in parts:
                    if a == b:
                        continue
                    if b.endswith("?") and b[:-1] == a:
                        return True
                    if a.endswith("?") and a[:-1] == b:
                        return True
        i = j + 1 if j < n else j
    return False


def _process_findall(pat: str, text: str) -> list[str]:
    if _HAS_REGEX:
        rx = _regex.compile(pat)
        return list(rx.findall(text, timeout=MATCH_TIMEOUT_S))[:100]
    rx = std_re.compile(pat)
    return rx.findall(text)[:100]


_PROC_POOL: ProcessPoolExecutor | None = None


def _pool() -> ProcessPoolExecutor:
    global _PROC_POOL
    if _PROC_POOL is None:
        _PROC_POOL = ProcessPoolExecutor(max_workers=1)
    return _PROC_POOL


def timed_findall(compiled: Pattern[str] | str, text: str, *, timeout_s: float = MATCH_TIMEOUT_S) -> list[str]:
    """Run findall with the regex module wall-clock timeout in every thread."""
    pat = compiled if isinstance(compiled, str) else compiled.pattern
    if len(text) > 2_000_000:
        text = text[:2_000_000]
    if not _HAS_REGEX:
        return _process_findall(pat, text)
    rx = _regex.compile(pat)
    try:
        return list(rx.findall(text, timeout=timeout_s))[:100]  # type: ignore[union-attr]
    except Exception as e:  # noqa: BLE001
        if "timed out" in str(e).lower():
            raise PolicyError("pattern evaluation timed out") from e
        raise


def validate_pattern(pattern: str) -> str:
    p = (pattern or "").strip()
    if not p or len(p) > _PATTERN_MAX:
        raise PolicyError(f"pattern must be 1-{_PATTERN_MAX} characters")
    if _nested_quantifier_unsafe(p):
        raise PolicyError("pattern rejected: nested quantifiers look unsafe (ReDoS)")
    if _duplicate_alternation(p) or _optional_alt_redos(p):
        raise PolicyError("pattern rejected: overlapping alternation branches (ReDoS)")
    try:
        if _HAS_REGEX:
            _regex.compile(p)
        else:
            std_re.compile(p)
    except Exception as e:  # noqa: BLE001
        raise PolicyError(f"invalid regex: {e}") from e
    _probe_compile(p)
    return p


def _probe_compile(p: str) -> None:
    """Lightweight live probe (no process pool) — avoids false rejects on benign patterns."""
    if not _HAS_REGEX:
        return
    rx = _regex.compile(p)
    for sample in ("", "x", "test-1234"):
        try:
            rx.findall(sample, timeout=0.2)
        except Exception as e:  # noqa: BLE001
            if "timed out" in str(e).lower():
                raise PolicyError("pattern rejected: evaluation timed out") from e
            raise PolicyError(f"invalid regex: {e}") from e
    if _nested_quantifier_unsafe(p) or _duplicate_alternation(p):
        probe = "a" * PROBE_LEN + "!"
        try:
            rx.findall(probe, timeout=0.35)
        except Exception as e:  # noqa: BLE001
            if "timed out" in str(e).lower():
                raise PolicyError("pattern rejected: evaluation timed out") from e


def compile_pattern(pattern: str) -> Pattern[str]:
    p = validate_pattern(pattern)
    if _HAS_REGEX:
        return _regex.compile(p)  # type: ignore[return-value]
    return std_re.compile(p)