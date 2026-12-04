"""CASB / DSPM-style public exposure scan (simulated fixtures when live APIs are not configured)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import Channel, ContentPart, DlpEvent, Visibility
from .policy import Engine, Policy


def live_m365() -> bool:
    return all(os.environ.get(k) for k in ("DLP_GRAPH_TENANT_ID", "DLP_GRAPH_CLIENT_ID", "DLP_GRAPH_CLIENT_SECRET"))


def load_fixture_findings(fixtures_dir: Path) -> list[dict[str, Any]]:
    p = fixtures_dir / "casb_public_exposure.json"
    if not p.exists():
        return []
    return json.loads(p.read_text())


def findings_to_events(rows: list[dict[str, Any]]) -> list[DlpEvent]:
    out: list[DlpEvent] = []
    for i, r in enumerate(rows):
        text = r.get("sample") or ""
        prov = r.get("provider", "m365")
        exp = r.get("exposure", "public")
        dest = "public" if exp in ("public", "anyone") else r.get("tenant", "unknown")
        attrs = {
            "provider": prov,
            "operation": "casb_scan",
            "exposure": exp,
            "resource": r.get("resource"),
            "tenant": r.get("tenant"),
            "casb_scan": True,
        }
        part = ContentPart(r.get("resource", "object"), text, len(text), None, r.get("labels") or [])
        out.append(
            DlpEvent(
                Channel.CLOUD,
                "casb-scan",
                "storage_exposure" if exp in ("public", "anyone") else "storage_object",
                "2026-11-22T08:00:00Z",
                r.get("owner"),
                [],
                r.get("tenant"),
                dest,
                [dest],
                None,
                [part] if text else [],
                Visibility.CONTENT if text else Visibility.METADATA_ONLY,
                len(text.encode()),
                f"casb-{i}",
                attrs,
            )
        )
    return out


def scan_simulated(fixtures_dir: Path, policy: Policy | None = None) -> dict[str, Any]:
    """Return exposure rows and optional policy matches (simulated M365 + GDrive)."""
    rows = load_fixture_findings(fixtures_dir)
    events = findings_to_events(rows)
    decisions = []
    if policy is not None:
        eng = Engine(policy)
        for ev in events:
            d = eng.evaluate(ev)
            if d.is_incident:
                decisions.append({"event_id": ev.native_id, "rules": [m["id"] for m in d.matched_rules]})
    return {
        "mode": "simulated",
        "live_m365": live_m365(),
        "findings": rows,
        "incidents_would_fire": decisions,
        "count": len(rows),
    }