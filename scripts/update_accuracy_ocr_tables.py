#!/usr/bin/env python3
"""Merge BEFORE/AFTER OCR matrix JSON lines into docs/ACCURACY.md."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "ACCURACY.md"


def _run(env: dict) -> list[dict]:
    out = subprocess.check_output([sys.executable, str(ROOT / "scripts" / "measure_ocr_realistic.py")], env=env, text=True)
    line = [ln for ln in out.splitlines() if ln.startswith("OCR_MATRIX_")][-1]
    return json.loads(line.split(" ", 1)[1])


def _table(rows: list[dict]) -> str:
    lines = ["| Condition | Precision | Recall | TP | FP | FN |", "|-----------|-----------|--------|----|----|-----|"]
    for r in rows:
        lines.append(
            f"| {r['condition']} | {r['precision']:.3f} | {r['recall']:.3f} | {r['tp']} | {r['fp']} | {r['fn']} |"
        )
    return "\n".join(lines)


def main() -> int:
    before = _run({**dict(__import__("os").environ), "DLP_OCR_LEGACY": "1"})
    after = _run({**dict(__import__("os").environ), "DLP_OCR_LEGACY": "0"})
    block = f"""
## Realistic image OCR (measured)

Synthetic corpus: skew (±8–15°), JPEG q=40, noise, low resolution, small type, dark/light backgrounds.
Classes: PAN, MyKad, IBAN, CNIC (detector hit on OCR text).

### Before preprocessing (single PSM 6)

{_table(before)}

### After preprocessing (deskew, threshold, upscale, multi-PSM budget)

{_table(after)}
"""
    text = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
    text = re.sub(r"\n## Realistic image OCR \(measured\).*", "", text, flags=re.S)
    DOC.write_text(text.rstrip() + "\n" + block.strip() + "\n", encoding="utf-8")
    print("Updated", DOC)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())