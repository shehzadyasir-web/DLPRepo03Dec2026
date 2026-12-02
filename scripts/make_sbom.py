#!/usr/bin/env python3
"""Software bill of materials (CycloneDX 1.5 JSON) for the DLP solution, with no extra tools.

Lists the installed Python distributions the server uses (from the running environment) and the Go agent's
module and toolchain (the agent uses the Go standard library only, so it has no third-party Go modules).
The C++ clipboard component and the browser extension have no third-party dependencies.

Usage: python scripts/make_sbom.py [--out sbom.cdx.json]
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.metadata as md
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _purl_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def python_components() -> list[dict]:
    wanted = set()
    for f in ("requirements-lock.txt",):
        p = ROOT / f
        if p.exists():
            for line in p.read_text().splitlines():
                line = line.split("#")[0].split(";")[0].strip()
                if "==" in line:
                    wanted.add(_purl_name(line.split("==")[0]))
    out = []
    for d in sorted(md.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = d.metadata["Name"]
        if not name or (wanted and _purl_name(name) not in wanted):
            continue
        comp = {"type": "library", "name": name, "version": d.version,
                "purl": f"pkg:pypi/{_purl_name(name)}@{d.version}"}
        lic = d.metadata.get("License-Expression") or d.metadata.get("License")
        if lic and len(lic) < 100:
            comp["licenses"] = [{"expression": lic}] if " " in lic.strip() else [{"license": {"name": lic.strip()}}]
        out.append(comp)
    return out


def go_components() -> list[dict]:
    mod = (ROOT / "agent" / "go.mod").read_text()
    name = re.search(r"^module\s+(\S+)", mod, re.M).group(1)
    go = re.search(r"^go\s+(\S+)", mod, re.M).group(1)
    comps = [{"type": "application", "name": f"dlp-agent ({name})", "version": "source",
              "description": "Windows endpoint agent; Go standard library only (no third-party modules)"},
             {"type": "platform", "name": "go-toolchain", "version": go, "purl": f"pkg:golang/std@{go}"}]
    for line in re.findall(r"^\s*([\w./-]+)\s+(v\S+)", mod, re.M):   # any future third-party requirement
        comps.append({"type": "library", "name": line[0], "version": line[1], "purl": f"pkg:golang/{line[0]}@{line[1]}"})
    return comps


def build() -> dict:
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                     "component": {"type": "application", "name": "dlp-prototype", "version": "source"}},
        "components": python_components() + go_components() + [
            {"type": "application", "name": "dlp-clipguard", "version": "source",
             "description": "C++17 Win32 clipboard component; no third-party libraries"},
            {"type": "application", "name": "dlp-browser-extension", "version": "source",
             "description": "Chrome/Edge MV3 extension; no third-party libraries"}],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="sbom.cdx.json")
    a = ap.parse_args()
    bom = build()
    Path(a.out).write_text(json.dumps(bom, indent=1))
    print(f"wrote {a.out}: {len(bom['components'])} components")


if __name__ == "__main__":
    main()
