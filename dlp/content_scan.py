"""Scan plain text against the active policy identifiers (built-ins, EDM, custom rules)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from .models import Channel
from .policy import Policy

if TYPE_CHECKING:
    from .service import DlpService


def scan_policy_text(pol: Policy, text: str, *, channel: Channel = Channel.NETWORK) -> list[str]:
    """Return identifier ids with at least one hit in text."""
    if not text:
        return []
    from .models import ContentPart

    part = ContentPart(name="scan", text=text)
    hits: list[str] = []
    for iid, ident in pol.identifiers.items():
        try:
            found = ident.find(part)
        except Exception:  # noqa: BLE001
            continue
        if found:
            hits.append(iid)
    return hits


def scan_active_policy(svc: "DlpService", text: str, *, channel: str = "network") -> list[str]:
    pol, _stale = svc.policy_service.current()
    ch = Channel(channel)
    return scan_policy_text(pol, text, channel=ch)


def scan_for_service(svc: "DlpService", text: str) -> list[str]:
    """Include custom-rule catalog matches (same as ingest path)."""
    ids = set(scan_active_policy(svc, text))
    store = svc.store
    from . import custom_rules as cr

    for row in store.list_custom_rules():
        if not row.get("enabled", True):
            continue
        api = cr.row_to_api(row)
        if api["rule_type"] not in ("regex", "data_id", "keywords"):
            continue
        try:
            r = cr.test_rule(api, text)
        except Exception:  # noqa: BLE001
            continue
        if r.get("matched"):
            ids.add(r.get("identifier", api["id"]))
    return sorted(ids)