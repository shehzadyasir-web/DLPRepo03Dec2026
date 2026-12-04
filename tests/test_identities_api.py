"""Monitored identities directory API."""


def test_identities_lists_incident_users(client, H):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/identities", headers=H("ana")).json
    assert r["source"] == "incidents"
    users = {x["user"] for x in r["items"]}
    assert "erin@acme.example" in users
    erin = next(x for x in r["items"] if x["user"] == "erin@acme.example")
    assert erin["incidents"] >= 1
    assert "anomaly_score" in erin