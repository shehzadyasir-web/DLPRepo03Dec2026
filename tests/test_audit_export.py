from conftest import auth as H


def test_audit_export_json(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/audit/export.json?limit=5", headers=H("sam"))
    assert r.status_code == 200
    body = r.get_json()
    assert "entries" in body and "uam_event_labels" in body