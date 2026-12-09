#!/usr/bin/env python3
"""Generate DataWarden logo (420x190), favicon, and extension icons (teal shield + navy)."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
NAVY = (10, 22, 45)
TEAL = (20, 184, 166)
TEAL_DARK = (13, 148, 136)
WHITE = (245, 248, 250)


def _shield(draw: ImageDraw.ImageDraw, cx: int, cy: int, w: int, h: int, fill, outline=None):
    pts = [
        (cx, cy - h // 2),
        (cx + w // 2, cy - h // 4),
        (cx + w // 2, cy + h // 6),
        (cx, cy + h // 2),
        (cx - w // 2, cy + h // 6),
        (cx - w // 2, cy - h // 4),
    ]
    draw.polygon(pts, fill=fill, outline=outline)


def draw_shield_icon(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    _shield(d, size // 2, size // 2, int(size * 0.72), int(size * 0.88), TEAL, TEAL_DARK)
    try:
        font = ImageFont.truetype("DejaVuSans-Bold.ttf", int(size * 0.42))
    except OSError:
        font = ImageFont.load_default()
    d.text((size // 2, size // 2), "D", fill=NAVY, font=font, anchor="mm")
    return img


def draw_logo() -> Image.Image:
    w, h = 420, 190
    img = Image.new("RGBA", (w, h), NAVY + (255,))
    d = ImageDraw.Draw(img)
    _shield(d, 72, h // 2, 100, 120, TEAL, TEAL_DARK)
    try:
        d_font = ImageFont.truetype("DejaVuSans-Bold.ttf", 72)
        w_font = ImageFont.truetype("DejaVuSans-Bold.ttf", 44)
    except OSError:
        d_font = w_font = ImageFont.load_default()
    d.text((72, h // 2), "D", fill=NAVY, font=d_font, anchor="mm")
    d.text((150, 78), "Data", fill=WHITE, font=w_font)
    d.text((150, 128), "Warden", fill=TEAL, font=w_font)
    return img


def main() -> None:
    targets = [
        (ROOT / "console/public/datawarden-logo.png", draw_logo()),
        (ROOT / "console/public/favicon.png", draw_shield_icon(64)),
    ]
    for path, im in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        im.save(path, "PNG")
        print("wrote", path)
    ext_dir = ROOT / "extension/icons"
    ext_dir.mkdir(parents=True, exist_ok=True)
    for sz in (16, 32, 48, 128):
        draw_shield_icon(sz).save(ext_dir / f"icon-{sz}.png", "PNG")
    # ICO for favicon optional
    draw_shield_icon(32).save(ROOT / "console/public/favicon.ico", format="ICO", sizes=[(32, 32)])
    uploads = ROOT / "uploads"
    uploads.mkdir(exist_ok=True)
    draw_logo().save(uploads / "datawarden-logo-420x190.png", "PNG")


if __name__ == "__main__":
    main()