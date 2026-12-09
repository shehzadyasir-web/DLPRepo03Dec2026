#!/usr/bin/env python3
"""Derive favicon and extension icons from the official DataWarden logo PNG (no redraw)."""
from __future__ import annotations

import shutil
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SRC_CANDIDATES = [
    ROOT / "uploads" / "datawarden-logo-420x190.png",
    ROOT / "uploads" / "datawarden-logo.png",
    Path("/home/ubuntu/.cursor/projects/workspace/uploads/datawarden-logo_d03d.png"),
]

# Shield + wordmark layout on 420x190 official art (shield only for favicon)
SHIELD_CROP = (8, 18, 142, 172)


def find_logo() -> Path:
    for p in SRC_CANDIDATES:
        if p.is_file():
            return p
    raise SystemExit("Official logo missing: place 420x190 PNG in uploads/datawarden-logo-420x190.png")


def shield_from_logo(full: Image.Image) -> Image.Image:
    return full.crop(SHIELD_CROP)


def main() -> None:
    src = find_logo()
    uploads = ROOT / "uploads"
    uploads.mkdir(exist_ok=True)
    dest_logo = uploads / "datawarden-logo-420x190.png"
    if src.resolve() != dest_logo.resolve():
        shutil.copy2(src, dest_logo)
    for target in (
        ROOT / "console/public/datawarden-logo.png",
        ROOT / "dlp/web/dist/datawarden-logo.png",
    ):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dest_logo, target)

    full = Image.open(dest_logo).convert("RGBA")
    if full.size != (420, 190):
        raise SystemExit(f"expected 420x190 logo, got {full.size}")

    shield = shield_from_logo(full)
    pub = ROOT / "console/public"
    pub.mkdir(parents=True, exist_ok=True)
    for sz in (32, 64):
        shield.resize((sz, sz), Image.Resampling.LANCZOS).save(pub / ("favicon.png" if sz == 64 else "favicon-32.png"), "PNG")
    shield.resize((32, 32), Image.Resampling.LANCZOS).save(pub / "favicon.ico", format="ICO", sizes=[(32, 32)])

    ext_dir = ROOT / "extension/icons"
    ext_dir.mkdir(parents=True, exist_ok=True)
    for sz in (16, 32, 48, 128):
        shield.resize((sz, sz), Image.Resampling.LANCZOS).save(ext_dir / f"icon-{sz}.png", "PNG")

    # dist favicons refreshed by `npm run build` (public/ copied); copy explicitly if dist exists
    dist = ROOT / "dlp/web/dist"
    if dist.is_dir():
        shutil.copy2(pub / "favicon.png", dist / "favicon.png")
        shutil.copy2(pub / "favicon.ico", dist / "favicon.ico")
        shutil.copy2(dest_logo, dist / "datawarden-logo.png")

    print("source", src)
    print("installed", dest_logo)


if __name__ == "__main__":
    main()