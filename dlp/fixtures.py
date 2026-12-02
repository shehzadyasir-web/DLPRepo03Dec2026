"""Load the synthetic fixture corpus produced by scripts/generate_fixtures.py."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Channel


def load_email_batch(fixtures_dir: Path) -> list[dict]:
    d = Path(fixtures_dir) / "email"
    manifest = json.loads((d / "manifest.json").read_text())
    return [{"envelope": m["envelope"], "message": (d / m["file"]).read_bytes()} for m in manifest]


def load_corpus(fixtures_dir: Path) -> list[tuple[Channel, Any]]:
    f = Path(fixtures_dir)
    return [
        (Channel.NETWORK, (f / "network_events.jsonl").read_text()),
        (Channel.EMAIL, load_email_batch(f)),
        (Channel.ENDPOINT, (f / "endpoint_events.jsonl").read_text()),
    ] + ([(Channel.CLOUD, (f / "cloud_events.jsonl").read_text())] if (f / "cloud_events.jsonl").exists() else [])


def load_expectations(fixtures_dir: Path) -> dict[str, dict]:
    p = Path(fixtures_dir) / "expectations.json"
    return json.loads(p.read_text()) if p.exists() else {}
