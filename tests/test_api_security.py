"""API: RBAC, unauthorized access to incident records, redaction, encryption at rest, audit integrity."""
import pytest

from conftest import ROOT


@pytest.fixture
def loaded(client, H):
    r = client.post("/api/dev/load-fixtures", headers=H("sam"))
    assert r.status_code == 200, r.json
    return r.json


def first(client, H, channel):
    return client.get(f"/api/incidents?channel={channel}", headers=H("ana")).json["items"][0]


def test_unauthenticated_and_bad_token_rejected(client, loaded):
    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/incidents/INC-00000001").status_code == 401


def test_role_permissions(client, H, loaded):
    iid = first(client, H, "network")["id"]
    assert client.get("/api/incidents", headers=H("val")).status_code == 200            # viewer reads
    assert client.post(f"/api/incidents/{iid}/assign", headers=H("val"), json={"assignee": "val"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/reveal", headers=H("ana"), json={"reason": "x" * 20}).status_code == 403
    assert client.get("/api/audit", headers=H("ana")).status_code == 403
    assert client.get("/api/incidents", headers=H("svc")).status_code == 403            # ingest-only service
    assert client.post("/api/policy/rollback", headers=H("paul"), json={}).status_code == 403
    assert client.post("/api/admin/connectors/email", headers=H("ana"), json={"available": False}).status_code == 403


def test_channel_scoped_analyst_cannot_see_other_channels(client, H, loaded):
    items = client.get("/api/incidents", headers=H("eli")).json["items"]
    assert items and {i["channel"] for i in items} == {"email"}
    net = first(client, H, "network")["id"]
    assert client.get(f"/api/incidents/{net}", headers=H("eli")).status_code == 404     # not 403: no existence leak
    assert client.post(f"/api/incidents/{net}/status", headers=H("eli"),
                       json={"status": "resolved", "resolution": "x"}).status_code == 404
    stats = client.get("/api/stats", headers=H("eli")).json["rows"]
    assert {r["channel"] for r in stats} == {"email"}


def test_redacted_by_default_and_encrypted_at_rest(client, H, loaded, app):
    inc = next(i for i in client.get("/api/incidents?q=R-PCI-001", headers=H("ana")).json["items"]
               if i["channel"] == "email")
    blob = str(client.get(f"/api/incidents/{inc['id']}", headers=H("ana")).json)
    assert "4111111111111111" not in blob and "••••1111" in blob
    ep = client.get("/api/incidents?channel=endpoint", headers=H("ana")).json["items"]
    assert ep and all("4c530001230817" not in str(i) and "fin-bkp-7" not in str(i).lower() for i in ep)
    raw = app.config["STORE"].raw_evidence_column(inc["id"])
    assert raw and "4111" not in raw and raw.startswith("gAAAA")                          # Fernet token
    # reveal: needs justification, then returns plaintext and is audited
    assert client.post(f"/api/incidents/{inc['id']}/reveal", headers=H("ivy"), json={"reason": "x"}).status_code == 400
    r = client.post(f"/api/incidents/{inc['id']}/reveal", headers=H("ivy"),
                    json={"reason": "case 991 legal hold review"})
    # PCI DSS 3.4.1/3.5.1 (default pan_evidence=truncated): even a justified reveal never yields a full PAN
    ev = str(r.json["evidence"])
    assert r.status_code == 200 and "411111******1111" in ev and "4111111111111111" not in ev
    assert len(r.json["evidence"]["pan_tokens"][0]["hmac"]) == 64
    audit = client.get("/api/audit?action=evidence.reveal", headers=H("aud")).json["entries"]
    assert audit[0]["actor"] == "ivy" and audit[0]["detail"]["reason"] == "case 991 legal hold review"


def test_denied_access_is_audited(client, H, loaded):
    client.get("/api/audit", headers=H("val"))
    entries = client.get("/api/audit?action=access.denied", headers=H("aud")).json["entries"]
    assert any(e["actor"] == "val" and e["target"] == "/api/audit" for e in entries)


def test_case_workflow(client, H, loaded):
    iid = first(client, H, "endpoint")["id"]
    assert client.post(f"/api/incidents/{iid}/assign", headers=H("ana"), json={"assignee": "ana"}).json["assignee"] == "ana"
    assert client.post(f"/api/incidents/{iid}/status", headers=H("ana"), json={"status": "resolved"}).status_code == 400
    r = client.post(f"/api/incidents/{iid}/status", headers=H("ana"),
                    json={"status": "false_positive", "resolution": "approved courier drive, ticket 77"})
    assert r.json["status"] == "false_positive"
    client.post(f"/api/incidents/{iid}/comments", headers=H("ana"), json={"body": "<script>x</script> note"})
    assert client.get(f"/api/incidents/{iid}", headers=H("ana")).json["comments"][0]["author"] == "ana"
    assert client.get("/api/incidents?status=false_positive", headers=H("ana")).json["items"][0]["id"] == iid


def test_keyset_pagination(client, H, loaded):
    seen, cursor = [], None
    while True:
        url = "/api/incidents?limit=7" + (f"&cursor={cursor}" if cursor else "")
        r = client.get(url, headers=H("ana")).json
        seen += [i["id"] for i in r["items"]]
        cursor = r["next_cursor"]
        if not cursor:
            break
    def _fixture_incidents(entry):
        if not isinstance(entry, dict) or "incidents" not in entry:
            return 0
        n = entry["incidents"]
        return len(n) if isinstance(n, list) else int(n)

    total = sum(_fixture_incidents(v) for v in loaded.values())
    extra = loaded.get("ueba_frank_warmup")
    if isinstance(extra, int):
        total += extra
    assert len(seen) == len(set(seen)) == total


def test_audit_chain_append_only_and_tamper_detection(client, H, loaded, app):
    assert client.get("/api/audit/verify", headers=H("aud")).json["ok"] is True
    db = app.config["DB"]
    with pytest.raises(Exception):
        db.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2")              # trigger blocks
    # simulate a DBA bypassing the trigger -> the hash chain still exposes it
    if db.dialect == "sqlite":
        db.execute("DROP TRIGGER trg_audit_no_update")
        db.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2")
    else:
        db.execute("ALTER TABLE audit_log DISABLE TRIGGER trg_audit_append_only")
        db.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = (SELECT MIN(seq) + 1 FROM audit_log)")
        db.execute("ALTER TABLE audit_log ENABLE TRIGGER trg_audit_append_only")
    v = client.get("/api/audit/verify", headers=H("aud")).json
    assert v["ok"] is False and v["first_bad_seq"] is not None


def test_security_headers(client, H):
    r = client.get("/api/me", headers=H("ana"))
    assert r.headers["Cache-Control"] == "no-store" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert client.get("/").headers["X-Frame-Options"] == "DENY"


def test_dev_endpoints_disabled_when_not_dev(db, users_file, tmp_path, monkeypatch):
    from dlp import app as appmod
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    a = appmod.create_app("ignored://", users_file, tmp_path / "d2", dev_mode=False).test_client()
    assert a.get("/api/dev/users").status_code == 404
    # Human static tokens are refused outside dev mode; auth runs before the dev-only 404.
    assert a.post("/api/dev/load-fixtures", headers={"Authorization": "Bearer tok-sam"}).status_code == 401
