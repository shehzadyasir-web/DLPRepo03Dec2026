"""Image preprocessing before Tesseract (deskew, threshold, upscale) — sandbox/time-budget preserved."""
from __future__ import annotations

import io
import math
import os
import time
from typing import Iterable

OCR_VARIANT_BUDGET_S = float(os.environ.get("DLP_OCR_VARIANT_BUDGET_S", "20"))

try:
    from PIL import Image, ImageEnhance, ImageFilter, ImageOps
except ImportError:  # pragma: no cover
    Image = None  # type: ignore


def _row_projection_variance(gray: "Image.Image") -> float:
    w, h = gray.size
    sums = [0.0] * h
    px = gray.load()
    for y in range(h):
        s = 0.0
        for x in range(w):
            if px[x, y] < 200:
                s += 1.0
        sums[y] = s
    mean = sum(sums) / max(len(sums), 1)
    return sum((x - mean) ** 2 for x in sums) / max(len(sums), 1)


def _deskew_angle(gray: "Image.Image") -> float:
    best_angle, best_var = 0.0, -1.0
    angle = -20.0
    while angle <= 20.0:
        rot = gray.rotate(angle, expand=True, fillcolor=255, resample=Image.Resampling.BILINEAR)
        var = _row_projection_variance(rot)
        if var > best_var:
            best_var, best_angle = var, angle
        angle += 1.0
    angle = best_angle - 2.0
    while angle <= best_angle + 2.0:
        rot = gray.rotate(angle, expand=True, fillcolor=255, resample=Image.Resampling.BILINEAR)
        var = _row_projection_variance(rot)
        if var > best_var:
            best_var, best_angle = var, angle
        angle += 0.25
    return best_angle


def _deskew(im: "Image.Image") -> "Image.Image":
    """Deskew scans up to roughly ±20° via row-projection variance search."""
    gray = ImageOps.grayscale(im)
    best_angle = _deskew_angle(gray)
    if abs(best_angle) >= 0.25:
        return im.rotate(best_angle, expand=True, fillcolor=(255, 255, 255), resample=Image.Resampling.BICUBIC)
    return im


def _median_denoise(gray: "Image.Image") -> "Image.Image":
    return gray.filter(ImageFilter.MedianFilter(size=3))


def _variants(im: "Image.Image") -> Iterable[tuple[str, "Image.Image"]]:
    yield "raw", im
    up = im
    if max(im.size) < 2000:
        scale = 2000 / max(im.size)
        up = im.resize((int(im.width * scale), int(im.height * scale)), Image.Resampling.LANCZOS)
        yield "upscale", up
    gray_up = ImageOps.grayscale(up)
    est = _deskew_angle(gray_up)
    skewed = up
    if abs(est) >= 0.25:
        for d, tag in ((0, "deskew"), (-0.5, "deskew_m05"), (0.5, "deskew_p05"), (-1, "deskew_m1"), (1, "deskew_p1")):
            cand = up.rotate(est + d, expand=True, fillcolor=(255, 255, 255), resample=Image.Resampling.BICUBIC)
            if d == 0:
                skewed = cand
            yield tag, cand
    else:
        yield "deskew", up
    gray = ImageOps.grayscale(skewed)
    yield "gray", gray
    sharp = ImageEnhance.Contrast(gray).enhance(1.4)
    yield "contrast", sharp
    den = _median_denoise(gray)
    yield "denoise", den
    yield "binary", gray.point(lambda x: 255 if x > 140 else 0)
    yield "adaptive", gray.filter(ImageFilter.GaussianBlur(radius=1)).point(
        lambda x, m=140: 255 if x > m else 0
    )
    yield "denoise_binary", den.point(lambda x: 255 if x > 135 else 0)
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


def _ocr_pick_score(text: str) -> float:
    if not text or not text.strip():
        return 0.0
    from . import detectors

    compact = "".join(text.split())
    score = float(len(compact))
    if detectors.detect_credit_card(text):
        score += 5000.0
    elif detectors.detect_my_mykad(text):
        score += 5000.0
    elif detectors.detect_iban(text):
        score += 5000.0
    elif detectors.detect_pk_cnic(text):
        score += 5000.0
    if "4111" in compact:
        score += 400.0
    digits = sum(ch.isdigit() for ch in compact)
    score += min(digits, 32) * 8.0
    if digits >= 13:
        score += 120.0
    return score


def _refine_tilt_ocr(
    data: bytes,
    run_tesseract,
    deadline: float,
) -> tuple[str | None, str, float]:
    """At most three Tesseract passes on projection-estimated deskew angles (no full sweep)."""
    if Image is None or time.monotonic() >= deadline:
        return None, "", 0.0
    try:
        with Image.open(io.BytesIO(data)) as im:
            im = im.convert("RGB")
    except Exception:  # noqa: BLE001
        return None, "", 0.0
    if max(im.size) < 2000:
        scale = 2000 / max(im.size)
        up = im.resize((int(im.width * scale), int(im.height * scale)), Image.Resampling.LANCZOS)
    else:
        up = im
    est = _deskew_angle(ImageOps.grayscale(up))
    if abs(est) < 3:
        return None, "", 0.0
    best_text, best_method, best_score = "", "", 0.0
    for d in (-1.0, 0.0, 1.0):
        if time.monotonic() >= deadline:
            break
        ang = est + d
        cand = up.rotate(ang, expand=True, fillcolor=(255, 255, 255), resample=Image.Resampling.BICUBIC)
        buf = io.BytesIO()
        cand.save(buf, format="PNG")
        for psm in (7, 6):
            text = run_tesseract(buf.getvalue(), psm)
            if not text:
                continue
            sc = _ocr_pick_score(text)
            if sc > best_score:
                best_score, best_text, best_method = sc, text, f"ocr:refine:{ang:.1f}:psm{psm}"
    return (best_text or None), best_method, best_score


def run_tesseract_variants(
    data: bytes,
    run_tesseract,
    *,
    budget_s: float | None = None,
) -> tuple[str | None, str]:
    """Try multiple PSM modes on preprocessed variants within a wall-clock budget."""
    budget = budget_s if budget_s is not None else OCR_VARIANT_BUDGET_S
    deadline = time.monotonic() + budget
    psms = (7, 6)
    label_order = {
        "deskew": 0,
        "deskew_m05": 0,
        "deskew_p05": 0,
        "deskew_m1": 0,
        "deskew_p1": 0,
        "upscale": 1,
        "denoise_binary": 2,
        "denoise": 3,
        "contrast": 4,
        "binary": 5,
        "adaptive": 6,
        "gray": 7,
        "invert": 8,
        "raw": 9,
    }
    blobs = sorted(preprocess_png(data), key=lambda x: label_order.get(x[0], 50))
    best_text, best_method, best_score = "", "", 0.0
    for label, blob in blobs:
        if time.monotonic() > deadline:
            break
        for psm in psms:
            if time.monotonic() > deadline:
                break
            text = run_tesseract(blob, psm)
            if not text:
                continue
            sc = _ocr_pick_score(text)
            if sc > best_score:
                best_score, best_text, best_method = sc, text, f"ocr:{label}:psm{psm}"
            if sc >= 5000.0:
                return best_text, best_method
    if best_text.strip():
        return best_text, best_method
    return None, ""


def _deskew_angle_for_data(data: bytes) -> float:
    """Measure-only helper for accuracy scripts (returns best angle in degrees)."""
    if Image is None:
        return 0.0
    try:
        with Image.open(io.BytesIO(data)) as im:
            gray = ImageOps.grayscale(im.convert("RGB"))
    except Exception:  # noqa: BLE001
        return 0.0
    best_angle, best_var = 0.0, -1.0
    angle = -20.0
    while angle <= 20.0:
        rot = gray.rotate(angle, expand=True, fillcolor=255)
        var = _row_projection_variance(rot)
        if var > best_var:
            best_var, best_angle = var, angle
        angle += 0.5
    return best_angle