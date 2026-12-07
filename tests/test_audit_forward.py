"""Audit log forwarding (PCI DSS 10.3.3)."""
from __future__ import annotations

from dlp.audit_forward import AuditForwarder


def test_audit_forward_http_delivers_and_health():
    received = []

    def post(url, body):
        received.append((url, body))

    fwd = AuditForwarder({"DLP_AUDIT_FORWARD_URL": "http://127.0.0.1:9/ingest", "DLP_DEV_MODE": "1"}, post=post)
    fwd.forward({"ts": "2026-01-01T00:00:00Z", "actor": "a", "action": "test", "target": None, "hash": "abc"})
    fwd.flush(3)
    assert received
    assert received[0][1]["type"] == "dlp_audit"
    assert fwd.healthy()