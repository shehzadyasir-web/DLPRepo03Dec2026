"""SIEM destination admin API."""
from __future__ import annotations

from conftest import auth as H


def test_siem_presets_and_destinations_rbac(client, H):
    assert client.get("/api/admin/siem/presets", headers=H("paul")).status_code == 403
    presets = client.get("/api/admin/siem/presets", headers=H("sam")).json
    assert any(p["id"] == "wazuh-syslog-json" for p in presets)
    r = client.post(
        "/api/admin/siem/destinations",
        headers=H("sam"),
        json={
            "name": "lab",
            "config": {
                "transport": "file",
                "format": "json_ecs",
                "file_path": "/tmp/dlp-siem-test.jsonl",
                "filters": {"kinds": ["audit"], "min_severity": "low"},
            },
        },
    )
    assert r.status_code in (200, 201, 401)