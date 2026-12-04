"""UEBA peer-group baselines and cold-start fallback."""
from __future__ import annotations

from dlp import ueba


def test_cold_start_uses_peer_group(svc):
    db = svc.store.db
    directory = {
        "alice@acme.example": {"groups": ["finance"]},
        "bob@acme.example": {"groups": ["finance"]},
    }
    for i, user in enumerate(("alice@acme.example", "bob@acme.example")):
        for j in range(5):
            db.execute(
                "INSERT INTO incidents(dedup_key,created_at,event_ts,channel,source,event_type,severity,user_id,"
                "destination,desired_action,effective_action,mode,simulated,visibility,rules,summary,notes,"
                "evidence_enc,policy_version,retention_until,updated_at,compliance,checklist,has_pan,has_sad,"
                "pan_shredded_at,outcome,outcome_detail,offline,agent_policy_version) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"peer-{user}-{j}",
                    "2026-12-01T10:00:00Z",
                    "2026-12-01T09:00:00Z",
                    "endpoint",
                    "test",
                    "file_copy",
                    "medium",
                    user,
                    "dest.internal",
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
                    "2026-12-01T10:00:00Z",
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
    peer = ueba.peer_group_baselines(db, directory)
    assert "finance" in peer
    prof = ueba.user_profile(db, "new-hire@acme.example", {**directory, "new-hire@acme.example": {"groups": ["finance"]}})
    assert prof["baseline_source"] in ("peer_group", "org")
    assert prof["cold_start"] is True


def test_api_ueba_user(client, H, svc):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/ueba/user/alice@acme.example", headers=H("sam"))
    assert r.status_code == 200
    body = r.json
    assert body["user"] == "alice@acme.example"
    assert "factors" in body and "risk_uplift" in body