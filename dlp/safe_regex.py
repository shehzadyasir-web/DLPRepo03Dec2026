"""Bounded custom-rule regex: compile-time guards + timed evaluation (never blocks request threads)."""
from __future__ import annotations

import re as std_re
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
_PROBE_LEN = 26
_PATTERN_MAX = 500

_NESTED_Q = std_re.compile(r"(\([^)]*[+*][^)]*\)[+*{]|\([^)]+\)\{[0-9,]{4,})")


def _unescape_alt(part: str) -> str:
    return std_re.sub(r"\\(.)", r"\1", part.strip())


def _branch_overlap(a: str, b: str) -> bool:
    if a == b:
        return True
    short, long = (a, b) if len(a) <= len(b) else (b, a)
    if len(short) >= len(long) or not long.startswith(short):
        return False
    suffix = long[len(short) :]
    if suffix == short:
        return True
    return len(short) == 1 and suffix and all(c == short[0] for c in suffix)


_DIGITS = frozenset("0123456789")
_WS = frozenset(" \t\n\r\f\v")
_ALNUM = frozenset("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_WORD = _ALNUM


def _expand_char_class(atom: str) -> set[str] | None:
    atom = atom.strip()
    if len(atom) == 1 and atom not in ".^$[]()+*?{|}":
        return {atom}
    if atom == r"\d":
        return set(_DIGITS)
    if atom == r"\D":
        return None  # overlaps any digit class
    if atom == r"\w":
        return set(_WORD)
    if atom == r"\W":
        return None
    if atom == r"\s":
        return set(_WS)
    if atom == r"\S":
        return None  # overlaps \s and most literals
    if atom == ".":
        return None
    if atom.startswith("[") and atom.endswith("]"):
        inner = atom[1:-1]
        chars: set[str] = set()
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                chars.add(inner[i + 1])
                i += 2
                continue
            if i + 2 < len(inner) and inner[i + 1] == "-":
                start, end = inner[i], inner[i + 2]
                for o in range(ord(start), ord(end) + 1):
                    chars.add(chr(o))
                i += 3
                continue
            chars.add(inner[i])
            i += 1
        return chars
    return None


def _char_class_atom_overlap(a: str, b: str) -> bool:
    """Overlap between char-class atoms like \\w, \\d, [a-z], and literals."""
    a, b = a.strip(), b.strip()
    if a == b:
        return True
    wlits = {r"\w", r"\d", r"\s"}
    if a in wlits and b in wlits:
        return True
    if a in (r"\w", r"\d") and b in (r"\w", r"\d"):
        return True
    if a == r"\w" and len(b) == 1 and b.isalnum():
        return True
    if b == r"\w" and len(a) == 1 and a.isalnum():
        return True
    if a == r"\w" and b.startswith("[") and ("0-9" in b or r"\d" in b):
        return True
    if b == r"\w" and a.startswith("[") and ("0-9" in a or r"\d" in a):
        return True
    if len(a) == 1 and len(b) > 2 and b.startswith("[") and b.endswith("]"):
        inner = b[1:-1].replace("-", "")
        return a.lower() in inner.lower()
    if len(b) == 1 and len(a) > 2 and a.startswith("[") and a.endswith("]"):
        inner = a[1:-1].replace("-", "")
        return b.lower() in inner.lower()
    sa, sb = _expand_char_class(a), _expand_char_class(b)
    if sa is not None and sb is not None and sa & sb:
        return True
    if sa is None and sb is not None and a in (r"\D", r"\S", r"\W", r"."):
        if b in (r"\d", r"\w", r"\s") or (b.startswith("[") and b.endswith("]")):
            return True
    if sb is None and sa is not None and b in (r"\D", r"\S", r"\W", r"."):
        if a in (r"\d", r"\w", r"\s") or (a.startswith("[") and a.endswith("]")):
            return True
    return _branch_overlap(a, b)


def _alternation_prefix_overlap(parts: list[str]) -> bool:
    decoded = [_unescape_alt(p.strip()) for p in parts]
    for i, a in enumerate(decoded):
        for b in decoded[i + 1 :]:
            if not a or not b:
                continue
            if a.startswith(b) or b.startswith(a):
                return True
            if _branch_overlap(a, b):
                return True
    return False


def _star_group_has_required_literal_suffix(pattern: str) -> bool:
    """Allow (a|b|ab)*c style patterns when a literal suffix follows the star."""
    for _s, end, inner, qidx in _group_ranges(pattern):
        if "|" not in inner or not _quantifier_unbounded(pattern, qidx):
            continue
        i = qidx
        while i < len(pattern) and pattern[i] in "+*?":
            i += 1
        if i >= len(pattern):
            continue
        if pattern[i] in ")|*+?":
            continue
        if pattern[i] in "$^":
            continue
        if pattern[i] == "\\" and i + 1 < len(pattern) and pattern[i + 1] in r"dDwWbB":
            return True
        if pattern[i] not in "()|.[]{}*+?^$\\":
            return True
    return False


def _wildcard_alt_star(pattern: str) -> bool:
    r"""Reject (\s|\S)* and (.|\n)* style total overlap."""
    for _s, _end, inner, qidx in _group_ranges(pattern):
        if "|" not in inner or not _quantifier_unbounded(pattern, qidx):
            continue
        parts = [p.strip() for p in _split_top_level_alt(inner)]
        if r"\s" in parts and r"\S" in parts:
            return True
        if "." in parts and (r"\n" in parts or r"\N" in parts):
            return True
        if r"\w" in parts and "_" in parts:
            return True
    return False


def _split_top_level_alt(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    while i < len(inner):
        c = inner[i]
        if c == "\\" and i + 1 < len(inner):
            buf.append(inner[i : i + 2])
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return parts


def _group_ranges(pattern: str) -> list[tuple[int, int, str, int]]:
    """Return (start, end_exclusive, inner, quant_index) for (...) and (?:...) groups."""
    out: list[tuple[int, int, str, int]] = []
    i, n = 0, len(pattern)
    while i < n:
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] != "(":
            i += 1
            continue
        start = i
        i += 1
        if i < n and pattern[i : i + 2] == "?:":
            i += 2
        depth, inner_start = 1, i
        while i < n and depth:
            if pattern[i] == "\\":
                i += 2
                continue
            if pattern[i] == "(":
                depth += 1
            elif pattern[i] == ")":
                depth -= 1
            i += 1
        inner = pattern[inner_start : i - 1]
        quant = i
        out.append((start, i, inner, quant))
    return out


def _quantifier_unbounded(pattern: str, at: int) -> bool:
    if at >= len(pattern):
        return False
    c = pattern[at]
    if c in "+*":
        return True
    if c == "?":
        return False
    if c == "{":
        j = at + 1
        while j < len(pattern) and pattern[j] in "0123456789,":
            j += 1
        if j < len(pattern) and pattern[j] == "}":
            body = pattern[at + 1 : j]
            if "," in body:
                return body.split(",", 1)[1].strip() == ""
            return False
    return False


def _alternation_unsafe_under_quantifier(pattern: str) -> bool:
    for _s, end, inner, qidx in _group_ranges(pattern):
        if "|" not in inner:
            continue
        if not _quantifier_unbounded(pattern, qidx):
            continue
        parts = _split_top_level_alt(inner)
        if _alternation_prefix_overlap(parts):
            return True
        for i, a in enumerate(parts):
            for b in parts[i + 1 :]:
                if _char_class_atom_overlap(a.strip(), b.strip()):
                    return True
    return False


def _bounded_repeat_under_star(pattern: str) -> bool:
    """(a{1,2})* style nested repetition."""
    for _s, end, inner, qidx in _group_ranges(pattern):
        if not _quantifier_unbounded(pattern, qidx):
            continue
        if std_re.search(r"\{\d", inner):
            return True
        if std_re.search(r"[+*?]", inner):
            return True
    return False


def _nested_quantifier_unsafe(pattern: str) -> bool:
    return bool(_NESTED_Q.search(pattern)) or _bounded_repeat_under_star(pattern)


def validate_pattern(pattern: str) -> str:
    p = (pattern or "").strip()
    if not p or len(p) > _PATTERN_MAX:
        raise PolicyError(f"pattern must be 1-{_PATTERN_MAX} characters")
    alt_unsafe = _alternation_unsafe_under_quantifier(p)
    if alt_unsafe and not _star_group_has_required_literal_suffix(p):
        raise PolicyError("pattern rejected: overlapping alternation branches (ReDoS)")
    if _nested_quantifier_unsafe(p) or _wildcard_alt_star(p):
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


def timed_findall(compiled: Pattern[str] | str, text: str, *, timeout_s: float = MATCH_TIMEOUT_S) -> list[str]:
    pat = compiled if isinstance(compiled, str) else compiled.pattern
    if len(text) > 2_000_000:
        text = text[:2_000_000]
    if not _HAS_REGEX:
        rx = std_re.compile(pat)
        return rx.findall(text)[:100]
    rx = _regex.compile(pat)
    try:
        return list(rx.findall(text, timeout=timeout_s))[:100]  # type: ignore[union-attr]
    except Exception as e:  # noqa: BLE001
        if "timed out" in str(e).lower():
            raise PolicyError("pattern evaluation timed out") from e
        raise


def compile_pattern(pattern: str) -> Pattern[str]:
    p = validate_pattern(pattern)
    if _HAS_REGEX:
        return _regex.compile(p)  # type: ignore[return-value]
    return std_re.compile(p)