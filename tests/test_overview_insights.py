"""Organisation risk score, compliance-rate, and KPI overview APIs."""
from __future__ import annotations


def test_overview_risk_shape_and_bounds(client, H):
    load = client.post("/api/dev/load-fixtures", headers=H("sam"))
    assert load.status_code == 200
    r = client.get("/api/overview/risk?days=30", headers=H("sam"))
    assert r.status_code == 200
    body = r.json
    assert 0 <= body["score"] <= 100
    assert body["band"] in ("low", "medium", "high", "critical")
    for k in (
        "open_severity",
        "critical_age",
        "would_block",
        "data_exposure",
        "agents_unhealthy",
        "mfa_gap",
        "compliance_fail",
        "ueba_anomaly",
    ):
        assert k in body["components"]
    assert "trend" in body and isinstance(body["trend"], list)
    assert "top_risky_users" in body
    u0 = body["top_risky_users"][0] if body["top_risky_users"] else {}
    if u0:
        assert set(u0) >= {"key", "score", "adaptive_level", "sparkline", "band"}
    assert client.get("/api/overview/risk").status_code == 401


def test_overview_kpis(client, H):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = client.get("/api/overview/kpis", headers=H("sam")).json
    assert "actions" in body and set(body["actions"]) >= {"block", "warn", "audit"}
    assert "by_data_type" in body
    for k in ("pan", "nric_mykad", "credentials", "pii"):
        assert k in body["by_data_type"]
    assert "top_triggered_policies" in body
    assert "false_positive_rate" in body
    assert body.get("users_involved", 0) >= 1
    assert body.get("mttr_hours") is not None or body.get("mttc_hours") is not None
    narrow = client.get("/api/overview/kpis?days=1", headers=H("sam")).json
    assert narrow.get("range_days") == 1
    assert client.get("/api/overview/kpis", headers=H("eli")).status_code == 200  # channel-scoped analyst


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


def test_overview_compliance_rate_matches_compliance_tabs(client, H):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    ov = client.get("/api/overview/compliance-rate", headers=H("aud")).json
    tabs = {
        "pci": client.get("/api/compliance/pci", headers=H("aud")).json,
        "rmit": client.get("/api/compliance/rmit", headers=H("aud")).json,
        "pdpa": client.get("/api/compliance/pdpa", headers=H("aud")).json,
    }
    for fw in ("pci", "rmit", "pdpa"):
        assert ov["frameworks"][fw]["pct"] == tabs[fw]["pass_rate_pct"]
        assert ov["frameworks"][fw]["pass"] == tabs[fw]["summary"]["PASS"]
        assert ov["frameworks"][fw]["action"] == tabs[fw]["summary"]["ACTION"]
        assert ov["frameworks"][fw]["fail"] == tabs[fw]["summary"]["FAIL"]
    expected_overall = round(
        sum(tabs[fw]["pass_rate_pct"] for fw in ("pci", "rmit", "pdpa")) / 3,
        1,
    )
    assert ov["overall_pct"] == expected_overall
    assert ov["frameworks"]["pdpa"]["pct"] == 100.0


def test_risk_weights_env_override(monkeypatch, client, H):
    monkeypatch.setenv("DLP_RISK_WEIGHTS", '{"open_severity": 0.5, "data_exposure": 0.2}')
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = client.get("/api/overview/risk", headers=H("sam")).json
    w = body["weights"]
    assert w["open_severity"] == 0.5
    assert w["data_exposure"] == 0.2
    assert body["weights"]["critical_age"] == 0.13