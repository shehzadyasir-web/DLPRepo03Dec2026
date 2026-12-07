"""Evidence encryption key custody metadata (PCI DSS 3.6.1 / 3.7)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .config import Settings

CUSTODY_FILENAME = "evidence_key_custody.json"
ALLOWED_PROVIDERS = frozenset(
    {"vault", "vault-transit", "vault-kv", "azkv", "awssm", "kms", "cloud-hsm", "file-vault-demo"},
)


def custody_meta_path(data_dir: Path) -> Path:
    return Path(data_dir) / CUSTODY_FILENAME


def load_custody_meta(data_dir: Path) -> dict[str, Any] | None:
    p = custody_meta_path(data_dir)
    if not p.exists():
        return None
    try:
        raw = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        return None
    return raw if isinstance(raw, dict) else None


def save_custody_meta(data_dir: Path, meta: dict[str, Any]) -> dict[str, Any]:
    p = custody_meta_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return meta


def external_key_custody_evidence(cfg: Settings, data_dir: Path | None = None) -> tuple[bool, str]:
    """True when keys are held outside the app data directory (env injection, key manager, or custody record)."""
    dd = data_dir or cfg.data_dir
    src = os.environ.get("DLP_EVIDENCE_KEYS_FROM") or os.environ.get("DLP_EGRESS_KEK_FROM")
    if src:
        meta = load_custody_meta(dd)
        kid = (meta or {}).get("key_id") or (meta or {}).get("transit_key") or "configured"
        rot = (meta or {}).get("rotated_at") or (meta or {}).get("last_rotation_at") or "see key manager"
        return True, (
            f"Keys loaded via {src}; custody key id {kid}; last rotation {rot}. "
            "Application data dir does not hold the master key material."
        )
    if cfg.evidence_keys and cfg.production:
        return True, (
            "DLP_EVIDENCE_KEYS injected at deploy time (cloud secret manager / KMS); "
            "rotate with `dlp rotate-evidence` and update the secret."
        )
    meta = load_custody_meta(dd)
    if meta:
        prov = str(meta.get("provider") or "").lower()
        if prov in ALLOWED_PROVIDERS and meta.get("key_id"):
            rot = meta.get("rotated_at") or meta.get("last_rotation_at") or "documented"
            demo = " [DEMO sample record]" if meta.get("demo") else ""
            return True, (
                f"External custody ({prov}): key id {meta['key_id']}; last rotation {rot}; "
                f"verified_at {meta.get('verified_at') or 'pending'}{demo}."
            )
    if cfg.evidence_keys:
        return True, (
            "DLP_EVIDENCE_KEYS set in the environment (not the default development key file). "
            "For production use a KMS/Vault source via DLP_EVIDENCE_KEYS_FROM."
        )
    return False, "Development key file in data dir (not acceptable in production)."