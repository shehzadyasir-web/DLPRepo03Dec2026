"""Phase 2 UEBA baselines and risk component."""
from __future__ import annotations

import datetime as dt

from dlp import ueba


def test_ueba_spike_raises_component(svc):
    db = svc.store.db
    user = "alice@acme.example"
    bl = {
        user: {
            "avg_daily_incidents": 0.2,
            "destinations": {"known.internal.example"},
            "off_hour_ratio": 0.05,
        }
    }
    now = dt.datetime.now(dt.timezone.utc)
    created = now.isoformat(timespec="seconds")
    event = (now - dt.timedelta(hours=2)).isoformat(timespec="seconds")
    for i in range(8):
        svc.store.db.execute(
            "INSERT INTO incidents(dedup_key,created_at,event_ts,channel,source,event_type,severity,user_id,"
            "destination,desired_action,effective_action,mode,simulated,visibility,rules,summary,notes,"
            "evidence_enc,policy_version,retention_until,updated_at,compliance,checklist,has_pan,has_sad,"
            "pan_shredded_at,outcome,outcome_detail,offline,agent_policy_version) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"ueba-{i}",
                created,
                event,
                "endpoint",
                "test",
                "file_copy",
                "high",
                user,
                f"new-dest-{i}.example",
                "alert",
                "alert",
                "monitor",
                True,
                "content",
                "[]",
                "{}",
                "[]",
                None,
                1,
                "2027-01-01T00:00:00Z",
                created,
                "[]",
                "[]",
                False,
                False,
                None,
                "not_verified",
                None,
                False,
                None,
            ),
        )
    f = ueba.user_anomaly_factors(db, user, baselines=bl)
    assert f["volume"] >= 1.0
    assert f["new_destinations"] >= 1.0
    score = ueba.ueba_component_score(db)
    assert score > 0


def test_overview_risk_includes_ueba(client, H):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = client.get("/api/overview/risk", headers=H("sam")).json
    assert "ueba_anomaly" in body["components"]