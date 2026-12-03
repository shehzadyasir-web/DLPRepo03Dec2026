"""Admin-defined detection rules merged into the active policy at load/approve time."""
from __future__ import annotations

import copy
import json
import re
import signal
from contextlib import contextmanager
from typing import Any

from .detectors import luhn_ok, make_keyword_detector, make_pattern_detector
from .policy import PolicyError

RULE_TYPES = ("regex", "keywords", "file_type", "data_id", "match_count")
ACTIONS = ("audit", "alert", "warn", "block", "quarantine")
SEVERITIES = ("low", "medium", "high", "critical")
PATTERN_MAX_LEN = 500
PATTERN_TIMEOUT_S = 0.25
REDOS_GUARD = re.compile(r"(\([^)]*[+*][^)]*\)[+*{]|\([^)]+\)\{[0-9,]{4,})")


@contextmanager
def _regex_timeout(seconds: float):
    def _handler(signum, frame):  # noqa: ARG001
        raise TimeoutError("regex evaluation timed out")

    if not hasattr(signal, "SIGALRM"):
        yield
        return
    prev = signal.signal(signal.SIGALRM, _handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prev)


def validate_pattern(pattern: str) -> str:
    p = (pattern or "").strip()
    if not p or len(p) > PATTERN_MAX_LEN:
        raise PolicyError(f"pattern must be 1-{PATTERN_MAX_LEN} characters")
    if REDOS_GUARD.search(p):
        raise PolicyError("pattern rejected: nested quantifiers look unsafe (ReDoS)")
    try:
        re.compile(p)
    except re.error as e:
        raise PolicyError(f"invalid regex: {e}") from e
    probe = "x" * 20
    with _regex_timeout(PATTERN_TIMEOUT_S):
        try:
            re.compile(p).findall(probe)
        except TimeoutError as e:
            raise PolicyError("pattern rejected: evaluation timed out") from e
    return p


def make_proximity_keyword_detector(keywords: list[str], proximity: int):
    kws = [k.strip() for k in keywords if k.strip()]
    if len(kws) < 2:
        return make_keyword_detector(kws)
    window = max(8, min(int(proximity or 80), 2000))

    def _detect(text: str) -> list[str]:
        low = text.lower()
        hits: list[str] = []
        for i, kw in enumerate(kws):
            pos = low.find(kw.lower())
            if pos < 0:
                return []
            start = max(0, pos - window)
            end = min(len(text), pos + len(kw) + window)
            slice_ = low[start:end]
            for other in kws[i + 1 :]:
                if other.lower() not in slice_:
                    return []
            hits.append(kw)
        return hits

    return _detect


def normalize_rule(raw: dict) -> dict:
    rid = str(raw.get("id") or "").strip().upper()
    if not rid or not re.fullmatch(r"CUST-[A-Z0-9-]{1,32}", rid):
        raise PolicyError("id must match CUST-... (uppercase)")
    rtype = str(raw.get("rule_type") or "").strip().lower()
    if rtype not in RULE_TYPES:
        raise PolicyError(f"rule_type must be one of {RULE_TYPES}")
    sev = str(raw.get("severity") or "medium").lower()
    if sev not in SEVERITIES:
        raise PolicyError(f"severity must be one of {SEVERITIES}")
    act = str(raw.get("action") or "alert").lower()
    if act == "audit":
        act = "alert"
    if act not in ACTIONS:
        raise PolicyError(f"action must be one of {ACTIONS}")
    chans = [str(c).lower() for c in (raw.get("channels") or [])]
    if not chans:
        raise PolicyError("channels required")
    spec = dict(raw.get("spec") or {})
    if rtype == "regex":
        validate_pattern(str(spec.get("pattern") or ""))
    elif rtype == "keywords":
        words = [str(x).strip() for x in (spec.get("keywords") or []) if str(x).strip()]
        if not words:
            raise PolicyError("keywords list required")
        spec["keywords"] = words
    elif rtype == "file_type":
        exts = [str(x).strip().lstrip(".").lower() for x in (spec.get("extensions") or []) if str(x).strip()]
        if not exts:
            raise PolicyError("extensions required")
        spec["extensions"] = exts
    elif rtype == "data_id":
        validate_pattern(str(spec.get("pattern") or ""))
        validator = str(spec.get("validator") or "").lower()
        if validator and validator not in ("luhn", "none"):
            raise PolicyError("validator must be luhn or none")
    elif rtype == "match_count":
        if int(spec.get("min_matches", 0)) < 1:
            raise PolicyError("match_count needs min_matches >= 1")
    scope = raw.get("scope") or {}
    compliance = [str(x) for x in (raw.get("compliance") or [])]
    return {
        "id": rid,
        "name": str(raw.get("name") or rid).strip()[:200],
        "enabled": bool(raw.get("enabled", True)),
        "rule_type": rtype,
        "severity": sev,
        "action": act,
        "channels": chans,
        "spec": spec,
        "scope": scope,
        "compliance": compliance,
        "min_matches": int(raw.get("min_matches") or spec.get("min_matches") or 1),
    }


def test_rule(rule: dict, text: str) -> dict:
    """Live sample test without persisting."""
    norm = normalize_rule(rule)
    ident_id = f"cust_{norm['id'].lower().replace('-', '_')}"
    hits: list[str] = []
    notes: list[str] = []
    if norm["rule_type"] == "regex":
        hits = make_pattern_detector(norm["spec"]["pattern"])(text)
    elif norm["rule_type"] == "keywords":
        prox = int(norm["spec"].get("proximity") or 0)
        fn = make_proximity_keyword_detector(norm["spec"]["keywords"], prox) if prox else make_keyword_detector(
            norm["spec"]["keywords"])
        hits = fn(text)
    elif norm["rule_type"] == "data_id":
        hits = make_pattern_detector(norm["spec"]["pattern"])(text)
        v = str(norm["spec"].get("validator") or "").lower()
        if v == "luhn":
            hits = [h for h in hits if luhn_ok("".join(c for c in h if c.isdigit()))]
    elif norm["rule_type"] == "file_type":
        notes.append("file_type rules apply to file events; testing uses synthetic filename matches")
        for ext in norm["spec"]["extensions"]:
            if ext in text.lower():
                hits.append(f"*.{ext}")
    elif norm["rule_type"] == "match_count":
        notes.append("match_count uses identifier hits from paired rule_type in spec")
        inner = copy.deepcopy(norm)
        inner["rule_type"] = norm["spec"].get("inner_type", "keywords")
        inner["spec"] = norm["spec"].get("inner_spec") or {}
        return test_rule(inner, text)
    count = len(hits)
    matched = count >= norm["min_matches"]
    return {"matched": matched, "hits": hits[:20], "count": count, "min_matches": norm["min_matches"], "notes": notes,
            "identifier": ident_id}


def strip_rule(raw: dict, rule_id: str) -> None:
    """Remove a custom rule and its identifier from a policy YAML dict."""
    rid = rule_id.strip().upper()
    ident_id = f"cust_{rid.lower().replace('-', '_')}"
    raw["rules"] = [r for r in (raw.get("rules") or []) if isinstance(r, dict) and r.get("id") != rid]
    idents = raw.get("identifiers") or {}
    idents.pop(ident_id, None)
    idents.pop(f"{ident_id}_inner", None)
    raw["identifiers"] = idents


def rules_for_refs(raw: dict, catalog_rows: list[dict]) -> list[dict]:
    refs = {str(x).upper() for x in (raw.get("custom_rule_refs") or [])}
    if not refs:
        return []
    by_id = {r["id"]: row_to_api(r) if "spec_json" in r else r for r in catalog_rows}
    out = []
    for rid in sorted(refs):
        if rid in by_id:
            out.append(by_id[rid])
    return out


def merge_into_raw(raw: dict, rules: list[dict]) -> None:
    """Inject custom rules into a policy YAML dict (identifiers + rules sections)."""
    raw.setdefault("identifiers", {})
    raw.setdefault("rules", [])
    existing_ids = {r["id"] for r in raw.get("rules") or [] if isinstance(r, dict) and r.get("id")}
    for row in rules:
        if not row.get("enabled", True):
            continue
        norm = normalize_rule(row)
        ident_id = f"cust_{norm['id'].lower().replace('-', '_')}"
        when: dict[str, Any] = {"min_matches": norm["min_matches"]}
        if norm["rule_type"] in ("regex", "data_id"):
            raw["identifiers"][ident_id] = {"pattern": norm["spec"]["pattern"]}
            if norm["rule_type"] == "data_id" and norm["spec"].get("validator") == "luhn":
                raw["identifiers"][ident_id]["validator"] = "luhn"
            when["identifiers"] = [ident_id]
        elif norm["rule_type"] == "keywords":
            spec = {"keywords": norm["spec"]["keywords"]}
            if norm["spec"].get("proximity"):
                spec["proximity"] = int(norm["spec"]["proximity"])
            raw["identifiers"][ident_id] = spec
            when["identifiers"] = [ident_id]
        elif norm["rule_type"] == "file_type":
            when["file_extensions"] = norm["spec"]["extensions"]
        elif norm["rule_type"] == "match_count":
            inner_id = f"{ident_id}_inner"
            raw["identifiers"][inner_id] = {"keywords": norm["spec"].get("keywords") or ["sample"]}
            when["identifiers"] = [inner_id]
            when["min_matches"] = norm["min_matches"]
        if norm["id"] in existing_ids:
            strip_rule(raw, norm["id"])
            existing_ids.discard(norm["id"])
        rule = {
            "id": norm["id"],
            "name": norm["name"],
            "severity": norm["severity"],
            "action": norm["action"],
            "channels": norm["channels"],
            "when": when,
            "scope": norm.get("scope") or {},
            "compliance": norm.get("compliance") or [],
            "enabled": True,
            "description": "Custom rule (console)",
        }
        raw["rules"].append(rule)
        existing_ids.add(norm["id"])


def row_to_api(row: dict) -> dict:
    spec = json.loads(row["spec_json"]) if isinstance(row.get("spec_json"), str) else (row.get("spec") or {})
    scope = json.loads(row["scope_json"]) if isinstance(row.get("scope_json"), str) else (row.get("scope") or {})
    compliance = json.loads(row["compliance_json"]) if isinstance(row.get("compliance_json"), str) else (
        row.get("compliance") or [])
    return {
        "id": row["id"],
        "name": row["name"],
        "enabled": bool(row.get("enabled")),
        "rule_type": row["rule_type"],
        "severity": row["severity"],
        "action": row["action"],
        "channels": json.loads(row["channels_json"]) if isinstance(row.get("channels_json"), str) else row["channels"],
        "spec": spec,
        "scope": scope,
        "compliance": compliance,
        "min_matches": row.get("min_matches", 1),
        "updated_at": row.get("updated_at"),
        "updated_by": row.get("updated_by"),
    }