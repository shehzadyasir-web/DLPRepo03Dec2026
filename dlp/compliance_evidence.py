"""Score RMiT / PDPA control rows and build PCI / RMiT / PDPA reports for tabs and overview."""
from __future__ import annotations

import datetime as dt
from typing import Any

from .pci import PASS, FAIL, ACTION, INFO


def build_compliance_reports(
    *,
    svc: Any,
    store: Any,
    settings: Any,
    pci: Any,
    notifier: Any | None,
    channels: list[str] | None,
    at: dt.datetime | None = None,
) -> dict[str, dict]:
    """Single code path for compliance tabs, overview widgets, and CSV exports."""
    from . import pdpa, rmit

    allowed = channels if channels else None
    pci_kw: dict = {}
    if at is not None:
        pci_kw["at"] = at
    return {
        "pci": pci.report(allowed, **pci_kw),
        "rmit": rmit.report(svc, allowed, store=store),
        "pdpa": pdpa.report(svc, store, settings, allowed, notifier),
    }


def compliance_framework_rings(reports: dict[str, dict]) -> dict[str, dict]:
    """Overview ring shape (pct, pass, action, fail, info) from full framework reports."""
    return {
        key: {k: v for k, v in pack_framework(reports[key]["summary"]).items() if k != "summary"}
        for key in ("pci", "rmit", "pdpa")
    }


def summarize(controls: list[dict]) -> dict[str, int]:
    out = {PASS: 0, FAIL: 0, ACTION: 0, INFO: 0}
    for c in controls:
        st = str(c.get("status") or INFO).upper()
        if st not in out:
            st = INFO
        out[st] += 1
    return out


def pass_rate_pct(summary: dict) -> float:
    """Pass share over scored controls (PASS+ACTION+FAIL); INFO is informational only."""
    p = int(summary.get(PASS, 0))
    a = int(summary.get(ACTION, 0))
    f = int(summary.get(FAIL, 0))
    denom = max(p + a + f, 1)
    return round(p / denom * 100, 1)


def pack_framework(summary: dict) -> dict:
    """Shared shape for overview compliance widgets and compliance tab pass rate."""
    summ = summary or {}
    return {
        "pct": pass_rate_pct(summ),
        "pass_rate_pct": pass_rate_pct(summ),
        "pass": int(summ.get(PASS, 0)),
        "action": int(summ.get(ACTION, 0)),
        "fail": int(summ.get(FAIL, 0)),
        "info": int(summ.get(INFO, 0)),
        "summary": summ,
    }


def attach_scores(rows: list[dict], scorer) -> list[dict]:
    out = []
    for row in rows:
        c = dict(row)
        c["status"], c["title"] = scorer(c)
        if "topic" in c and not c.get("title"):
            c["title"] = c["topic"]
        if "application_evidence" in c and not c.get("evidence"):
            c["evidence"] = c["application_evidence"]
        out.append(c)
    return out