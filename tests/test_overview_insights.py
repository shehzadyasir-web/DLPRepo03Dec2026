"""Organisation risk score and compliance-rate overview APIs."""
from __future__ import annotations


def test_overview_risk_shape_and_bounds(client, H):
    load = client.post("/api/dev/load-fixtures", headers=H("sam"))
    assert load.status_code == 200
    r = client.get("/api/overview/risk?days=30", headers=H("sam"))
    assert r.status_code == 200
    body = r.json
    assert 0 <= body["score"] <= 100
    assert body["band"] in ("low", "medium", "high", "critical")
    for k in ("open_severity", "critical_age", "would_block", "agents_unhealthy", "mfa_gap", "compliance_fail"):
        assert k in body["components"]
    assert "trend" in body and isinstance(body["trend"], list)
    assert "top_risky_users" in body
    assert "kpis" in body
    kpis = body["kpis"]
    assert "actions" in kpis and set(kpis["actions"]) >= {"block", "warn", "audit"}
    assert client.get("/api/overview/risk").status_code == 401


def test_overview_compliance_rate_requires_permission(client, H):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    ok = client.get("/api/overview/compliance-rate", headers=H("sam"))
    assert ok.status_code == 200
    body = ok.json
    assert "overall_pct" in body
    for fw in ("pci", "rmit", "pdpa"):
        assert fw in body["frameworks"]
        ring = body["frameworks"][fw]
        assert set(ring) >= {"pct", "pass", "action", "fail"}
    assert client.get("/api/overview/compliance-rate", headers=H("paul")).status_code == 403


def test_risk_weights_env_override(monkeypatch, client, H):
    monkeypatch.setenv("DLP_RISK_WEIGHTS", '{"open_severity": 0.5, "mfa_gap": 0.5}')
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = client.get("/api/overview/risk", headers=H("sam")).json
    w = body["weights"]
    assert w["open_severity"] == 0.5
    assert w["mfa_gap"] == 0.5
    assert body["weights"]["critical_age"] == 0.18  # default preserved for other keys