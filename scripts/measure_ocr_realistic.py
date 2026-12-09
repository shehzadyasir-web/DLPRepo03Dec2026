#!/usr/bin/env python3
"""Build realistic OCR fixture conditions and measure detector precision/recall on extracted text.

Prints BEFORE/AFTER tables for docs/ACCURACY.md. Run twice: DLP_OCR_LEGACY=1 for before baseline.
"""
from __future__ import annotations

import io
import json
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dlp import detectors as D  # noqa: E402
from dlp import extract as X  # noqa: E402

try:
    from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont
except ImportError:
    raise SystemExit("Pillow required")

CONDITIONS = [
    "baseline",
    "skew_8deg",
    "skew_15deg",
    "jpeg_q40",
    "noise",
    "lowres",
    "small_font",
    "dark_bg",
    "light_noise",
]


def _font(size: int = 28):
    for path in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _render(text: str, *, font_size: int = 28, dark: bool = False) -> Image.Image:
    w, h = 1000, 200
    bg = (20, 20, 20) if dark else (250, 250, 250)
    fg = (240, 240, 240) if dark else (10, 10, 10)
    im = Image.new("RGB", (w, h), bg)
    dr = ImageDraw.Draw(im)
    dr.text((24, 70), text, fill=fg, font=_font(font_size))
    im.info["text"] = text
    return im


def _condition(im: Image.Image, name: str, rnd: random.Random) -> bytes:
    if name == "skew_8deg":
        im = im.rotate(8, expand=True, fillcolor=(255, 255, 255))
    elif name == "skew_15deg":
        im = im.rotate(15, expand=True, fillcolor=(255, 255, 255))
    elif name == "jpeg_q40":
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=40)
        return buf.getvalue()
    elif name == "noise":
        im = im.filter(ImageFilter.GaussianBlur(radius=0.6))
        im = ImageEnhance.Contrast(im).enhance(1.4)
    elif name == "lowres":
        im = im.resize((im.width // 2, im.height // 2), Image.Resampling.BILINEAR)
    elif name == "small_font":
        im = _render(im.info.get("text", ""), font_size=14)
    elif name == "dark_bg":
        im = _render(im.info.get("text", ""), dark=True)
    elif name == "light_noise":
        im = im.point(lambda p: min(255, max(0, p + rnd.randint(-25, 25))))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


SAMPLES = {
    "pan": ("PAN 4111 1111 1111 1111", D.detect_credit_card),
    "mykad": ("MyKad 880101145566", D.detect_my_mykad),
    "iban": ("IBAN GB82 WEST 1234 5698 7654 32", D.detect_iban),
    "cnic": ("CNIC 35201-1234567-1", D.detect_pk_cnic),
}


def score(detector, text: str | None) -> bool:
    if not text:
        return False
    return bool(detector(text))


def main() -> int:
    global CONDITIONS  # noqa: PLW0603
    if os.environ.get("OCR_MATRIX_QUICK") == "1":
        CONDITIONS = ["baseline"]
    rnd = random.Random(42)
    legacy = os.environ.get("DLP_OCR_LEGACY", "0") == "1"
    if legacy:
        # force single-pass OCR for BEFORE table
        import dlp.extract as ex

        def _legacy(data: bytes) -> X.Extracted:
            rc, out, _ = ex._run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"], data)  # noqa: SLF001
            t = out.decode("utf-8", "replace") if rc == 0 else ""
            return X.Extracted(t, method="ocr") if t.strip() else X.Extracted(None, "OCR found no text")

        extract_fn = lambda name, data: _legacy(data)  # noqa: E731
        label = "before"
    else:
        extract_fn = lambda name, data: X.extract(name, data)  # noqa: E731
        label = "after"

    rows = []
    for cond in CONDITIONS:
        tp = fp = fn = tn = 0
        for cls, (phrase, det) in SAMPLES.items():
            im = _render(phrase)
            im.info["text"] = phrase
            data = _condition(im, cond, rnd) if cond != "baseline" else _condition(im, "baseline", rnd)
            got = extract_fn(f"{cls}.png", data)
            hit = score(det, got.text)
            if hit:
                tp += 1
            else:
                fn += 1
            neg = _condition(_render("Team lunch at noon on Friday."), cond, rnd)
            got_n = extract_fn("neg.png", neg)
            if score(det, got_n.text):
                fp += 1
            else:
                tn += 1
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        rows.append({"condition": cond, "precision": round(prec, 3), "recall": round(rec, 3), "tp": tp, "fp": fp, "fn": fn})
    print(f"OCR_MATRIX_{label.upper()}", json.dumps(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())