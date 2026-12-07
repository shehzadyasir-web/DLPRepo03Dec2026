"""Per-destination event filters."""
from __future__ import annotations

from ..notify import SEVERITY_RANK


def matches(filters: dict | None, *, kind: str, payload: dict) -> bool:
    f = filters or {}
    kinds = f.get("kinds") or ["audit", "incident"]
    if kind not in kinds:
        return False
    channels = f.get("channels") or []
    min_sev = f.get("min_severity", "low")
    min_rank = SEVERITY_RANK.get(str(min_sev).lower(), 1)
    if kind == "incident":
        inc = payload
        if channels and inc.get("channel") not in channels:
            return False
        return SEVERITY_RANK.get(str(inc.get("severity") or "low"), 1) >= min_rank
    actions = f.get("audit_actions") or []
    if actions and payload.get("action") not in actions:
        return False
    return True