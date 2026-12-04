"""Score RMiT / PDPA control rows for console summaries (PCI uses dlp/pci.py)."""
from __future__ import annotations

from .pci import PASS, FAIL, ACTION, INFO


def summarize(controls: list[dict]) -> dict[str, int]:
    out = {PASS: 0, FAIL: 0, ACTION: 0, INFO: 0}
    for c in controls:
        st = str(c.get("status") or INFO).upper()
        if st not in out:
            st = INFO
        out[st] += 1
    return out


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