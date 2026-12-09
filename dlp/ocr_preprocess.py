"""Image preprocessing before Tesseract (deskew, threshold, upscale) — sandbox/time-budget preserved."""
from __future__ import annotations

import io
import math
import os
import time
from typing import Iterable

OCR_VARIANT_BUDGET_S = float(os.environ.get("DLP_OCR_VARIANT_BUDGET_S", "8"))

try:
    from PIL import Image, ImageEnhance, ImageFilter, ImageOps
except ImportError:  # pragma: no cover
    Image = None  # type: ignore


def _deskew(im: "Image.Image") -> "Image.Image":
    """Light deskew for scans in roughly ±15° (estimate from projection)."""
    gray = ImageOps.grayscale(im)
    w, h = gray.size
    best_angle, best_var = 0.0, -1.0
    for angle in range(-15, 16, 3):
        rot = gray.rotate(angle, expand=True, fillcolor=255)
        hist = rot.resize((min(256, rot.width), min(64, rot.height))).histogram()
        # variance of horizontal ink projection
        step = max(1, len(hist) // 256)
        band = [sum(hist[i : i + step]) for i in range(0, len(hist), step)]
        mean = sum(band) / len(band)
        var = sum((x - mean) ** 2 for x in band) / len(band)
        if var > best_var:
            best_var, best_angle = var, angle
    if abs(best_angle) >= 3:
        return im.rotate(best_angle, expand=True, fillcolor=(255, 255, 255))
    return im


def _variants(im: "Image.Image") -> Iterable[tuple[str, "Image.Image"]]:
    yield "raw", im
    up = im
    if max(im.size) < 1200:
        scale = 1200 / max(im.size)
        up = im.resize((int(im.width * scale), int(im.height * scale)), Image.Resampling.LANCZOS)
        yield "upscale", up
    skewed = _deskew(up)
    if skewed is not up:
        yield "deskew", skewed
    gray = ImageOps.grayscale(skewed)
    yield "gray", gray
    yield "binary", gray.point(lambda x: 255 if x > 140 else 0)
    yield "adaptive", gray.filter(ImageFilter.GaussianBlur(radius=1)).point(
        lambda x, m=140: 255 if x > m else 0
    )
    dark_bg = ImageOps.invert(gray)
    yield "invert", dark_bg


def preprocess_png(data: bytes) -> list[tuple[str, bytes]]:
    """Return labeled PNG blobs to feed Tesseract (largest first)."""
    if Image is None:
        return [("raw", data)]
    try:
        with Image.open(io.BytesIO(data)) as im:
            im = im.convert("RGB")
    except Exception:  # noqa: BLE001
        return [("raw", data)]
    out: list[tuple[str, bytes]] = []
    for label, variant in _variants(im):
        buf = io.BytesIO()
        variant.save(buf, format="PNG")
        out.append((label, buf.getvalue()))
    return out


def run_tesseract_variants(
    data: bytes,
    run_tesseract,
    *,
    budget_s: float | None = None,
) -> tuple[str | None, str]:
    """Try multiple PSM modes on preprocessed variants within a wall-clock budget."""
    budget = budget_s if budget_s is not None else OCR_VARIANT_BUDGET_S
    deadline = time.monotonic() + budget
    psms = (6, 4, 11, 3)
    best_text, best_method = "", ""
    for label, blob in preprocess_png(data):
        if time.monotonic() > deadline:
            break
        for psm in psms:
            if time.monotonic() > deadline:
                break
            text = run_tesseract(blob, psm)
            if text and len(text.strip()) > len(best_text.strip()):
                best_text, best_method = text, f"ocr:{label}:psm{psm}"
    if best_text.strip():
        return best_text, best_method
    return None, ""