"""Audit log forwarding (PCI DSS 10.3.3) via SIEM forwarder."""
from __future__ import annotations

from dlp.siem.forwarder import SiemForwarder


def test_audit_forward_file_delivers_and_health(db, tmp_path, monkeypatch):
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", "")
    out = tmp_path / "audit.jsonl"
    fwd = SiemForwarder(db, tmp_path)
    from dlp.siem import config_store

    config_store.create_destination(
        db, "test-file", {"transport": "file", "format": "json_ecs", "file_path": str(out),
                         "filters": {"kinds": ["audit"], "min_severity": "low"}},
    )
    fwd.reload()
    try:
        fwd.emit_audit({"ts": "2026-01-01T00:00:00Z", "actor": "a", "action": "test", "target": None, "hash": "abc"})
        fwd.flush(5)
        assert out.read_text().strip()
        assert fwd.healthy()
    finally:
        fwd.close()