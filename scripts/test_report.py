#!/usr/bin/env python3
"""Render docs/test-results.xml (pytest --junitxml) into docs/TEST_RESULTS.md."""
import collections
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
root = ET.parse(ROOT / "docs/test-results.xml").getroot()
suite = root if root.tag == "testsuite" else root[0]
cases = suite.findall("testcase")
by_file = collections.OrderedDict()
for c in cases:
    status = "FAIL" if c.find("failure") is not None or c.find("error") is not None else \
             "SKIP" if c.find("skipped") is not None else "PASS"
    by_file.setdefault(c.get("classname"), []).append((c.get("name"), status, float(c.get("time", 0))))
backend = collections.Counter("postgres" if "[postgres" in c.get("name") else
                              "sqlite" if "[sqlite" in c.get("name") else "no-db" for c in cases)
lines = ["# Test results", "",
         f"- Run: {suite.get('timestamp', '')[:19]}, host {suite.get('hostname', '')}",
         f"- **{suite.get('tests')} tests: {int(suite.get('tests')) - int(suite.get('failures')) - int(suite.get('errors')) - int(suite.get('skipped'))} passed, "
         f"{suite.get('failures')} failed, {suite.get('errors')} errors, {suite.get('skipped')} skipped** in {float(suite.get('time')):.1f}s",
         f"- Backends: PostgreSQL 16 ({backend['postgres']} tests), SQLite ({backend['sqlite']}), engine-only ({backend['no-db']})",
         "- All data synthetic. Enforcement simulated.", "",
         "Re-generate: `pytest --junitxml=docs/test-results.xml && python3 scripts/test_report.py`", ""]
for cls, items in by_file.items():
    lines += [f"## {cls}", "", "| Test | Result |", "|---|---|"]
    lines += [f"| `{n}` | {s} |" for n, s, _ in items]
    lines.append("")
(ROOT / "docs/TEST_RESULTS.md").write_text("\n".join(lines))
print("\n".join(lines[:6]))
