"""PCI DSS v4.0.1 support: detection, SAD/PAN handling in the DLP's own store, 12.10.7 workflow, Req 8
console controls, audit requirements and the compliance report. Synthetic data only (published test PANs)."""
from __future__ import annotations

import datetime as dt
import json

import pytest
import yaml
from cryptography.fernet import Fernet

from conftest import POLICY, ROOT, auth as H, principal
from dlp import accounts as acct, detectors as D, mfa
from dlp.config import ConfigError, Settings
from dlp.models import Channel, ContentPart, DlpEvent
from dlp.policy import Engine, Policy, PolicyError
from dlp.store import Store, pci_scrub
from test_channels import lines as net_lines
from test_mfa import PW, Flow, _age, ago

TRACK1 = "%B4111111111111111^SYNTHETIC/TEST^28121010000000000000?"
TRACK2 = ";5555555555554444=28121010000000000?"


def raw():
    return yaml.safe_load(POLICY.read_text())


def pol_with(**pci):
    d = raw()
    d["pci"] = {**d["pci"], **pci}
    return Policy.from_dict(d, ROOT / "policies")


def ev(channel=Channel.ENDPOINT, text="card 4111 1111 1111 1111", event_type="file_copy", dest="usb",
       device=None, attrs=None, nid="t"):
    return DlpEvent(channel, "test", event_type, "2026-11-20T10:00:00Z", "erin@acme.example", ["sales"], "WS-ERIN",
                    dest, [dest], device, [ContentPart("f.txt", text, len(text))], attributes=attrs or {},
                    native_id=nid)


# ---------------------------------------------------------------------------- detection
@pytest.mark.parametrize("pan,brand", [
    ("4111111111111111", "visa"), ("5555555555554444", "mastercard"), ("2223000048400011", "mastercard"),
    ("378282246310005", "amex"), ("6011111111111117", "discover"), ("3530111333300000", "jcb"),
    ("30569309025904", "diners"), ("6200000000000005", "unionpay")])
def test_card_brands_detected(pan, brand):
    assert D.card_brand(pan) == brand and D.BUILTIN["credit_card"](f"pan {pan} end") == [pan]


def test_luhn_valid_but_no_brand_iin_is_not_a_pan():
    assert D.BUILTIN["credit_card"]("ref 1234567812345670") == []          # passes Luhn, no issuer range


def test_sad_detectors_and_proximity():
    assert D.BUILTIN["track_data"](f"log {TRACK1}") and D.BUILTIN["track_data"](TRACK2)
    assert D.BUILTIN["card_verification"]("card 4111 1111 1111 1111 CVV2: 123") == ["CVV2: 123"]
    assert D.BUILTIN["pin_data"]("PAN 5555555555554444 PIN: 4321") == ["PIN: 4321"]
    # CVV/PIN words without any PAN nearby are not SAD (e.g. "PIN: 1234" on a door code memo)
    assert D.BUILTIN["card_verification"]("CVV2: 123") == [] and D.BUILTIN["pin_data"]("door PIN: 1234") == []


def test_truncation_is_bin_plus_last_four():
    assert D.truncate_pan("4111 1111 1111 1111") == "411111******1111"
    assert D.truncate_pan("378282246310005") == "378282*****0005"


# ---------------------------------------------------------------------------- policy / CDE scope
def test_policy_pci_validation():
    for bad, msg in (({"pan_evidence": "clear"}, "pan_evidence"), ({"min_incident_retention_days": 90}, "365")):
        with pytest.raises(PolicyError, match=msg):
            pol_with(**bad)


def test_cde_scope_endpoint_and_cloud():
    pol = Policy.from_dict(raw(), ROOT / "policies")
    eng = Engine(pol)
    cde_dev = {"vid": "0951", "pid": "1666", "serial": "ACME-CDE-01", "id": "0951:1666:acme-cde-01", "kind": "usb_mass_storage"}
    other = {"vid": "0951", "pid": "1666", "serial": "ACME-ENC-0001", "id": "0951:1666:acme-enc-0001", "kind": "usb_mass_storage"}
    ids = lambda d: sorted(m["id"] for m in d.matched_rules)  # noqa: E731
    assert "R-PCI-020" not in ids(eng.evaluate(ev(device=cde_dev, dest=cde_dev["id"])))
    assert "R-PCI-020" in ids(eng.evaluate(ev(device=other, dest=other["id"])))
    cloud = lambda bucket, public: ev(Channel.CLOUD, event_type="storage_object", dest=f"s3://{bucket}",  # noqa: E731
                                      attrs={"bucket": f"s3://{bucket}", "public": public, "provider": "s3"})
    assert "R-PCI-020" not in ids(eng.evaluate(cloud("acme-cde-vault", False)))
    assert "R-PCI-020" in ids(eng.evaluate(cloud("acme-cde-vault", True)))          # a public CDE bucket is not CDE
    assert "R-PCI-020" in ids(eng.evaluate(cloud("evil-acme-cde-vault", False)))    # glob anchored at the start
    d = eng.evaluate(cloud("acme-reports", False))
    assert "PCI-DSS-4.0.1:12.10.7" in d.compliance and len(d.checklist) == 4


# ---------------------------------------------------------------------------- the DLP's own data store
def _all_text(store: Store, iid: str) -> str:
    row = store.db.execute("SELECT * FROM incidents WHERE seq = ?", (int(iid.split("-")[1]),))[0]
    dec = store._fernet.decrypt(row["evidence_enc"].encode()).decode()
    return json.dumps({k: str(v) for k, v in row.items()}) + dec


def test_sad_is_never_stored_even_encrypted(svc, P):
    res = svc.ingest(Channel.NETWORK, net_lines("network_events.jsonl", {"N-016"}), P("svc"))
    eps = svc.ingest(Channel.ENDPOINT, net_lines("endpoint_events.jsonl", {"D-014"}), P("svc"))
    for iid in res["incidents"] + eps["incidents"]:
        blob = _all_text(svc.store, iid)
        for secret in ("^SYNTHETIC/TEST^", "%B4111", "2812101", "CVV2: 123", "4111111111111111"):
            assert secret not in blob, (iid, secret)
        inc = svc.store.get(iid)
        assert inc["has_sad"] and "[SAD]" in json.dumps(inc["summary"])
        assert "PCI-DSS-4.0.1:3.3.1" in inc["compliance"]
        assert "SAD not retained" in json.dumps(svc.store.reveal(iid))


def test_pan_truncated_with_keyed_hash(svc, P, db):
    a = svc.ingest(Channel.NETWORK, net_lines("network_events.jsonl", {"N-001"}), P("svc"))["incidents"][0]
    b = svc.ingest(Channel.CLOUD, net_lines("cloud_events.jsonl", {"C-010"}), P("svc"))["incidents"][0]
    ea, eb = svc.store.reveal(a), svc.store.reveal(b)
    assert "4111111111111111" not in _all_text(svc.store, a) and "411111******1111" in json.dumps(ea)
    ha = {t["truncated"]: t["hmac"] for t in ea["pan_tokens"]}
    hb = {t["truncated"]: t["hmac"] for t in eb["pan_tokens"]}
    assert ha["411111******1111"] == hb["411111******1111"]                  # correlate the same card
    assert ha["411111******1111"] != __import__("hashlib").sha256(b"4111111111111111").hexdigest()   # keyed
    other = Store(db, Fernet.generate_key())
    assert other.pan_hash("4111111111111111") != svc.store.pan_hash("4111111111111111")


def test_scrub_free_text():
    t = f"refund for 4111 1111 1111 1111 cvv2: 123 {TRACK2}"
    out = pci_scrub(t, "truncated")
    assert "4111 1111 1111 1111" not in out and "411111******1111" in out and "cvv2: 123" not in out
    assert "=2812" not in out
    assert "4111 1111 1111 1111" in pci_scrub(t, "encrypted") and "cvv2: 123" not in pci_scrub(t, "encrypted")


def test_encrypted_mode_crypto_shredding(store):
    pol = pol_with(pan_evidence="encrypted", pan_evidence_days=30)
    d = Engine(pol).evaluate(ev(text="cards 4111 1111 1111 1111 and 5555555555554444", device=None, dest="usb"))
    iid, _ = store.record(d)
    assert "4111111111111111" in json.dumps(store.reveal(iid))               # full PAN within the period
    assert store.shred_pan_evidence(30) == 0                                 # not yet due
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=31)
    assert store.shred_pan_evidence(30, now=later) == 1
    after = json.dumps(store.reveal(iid))
    assert "4111111111111111" not in after and "411111******1111" in after and "555555******4444" in after
    assert store.get(iid)["pan_shredded_at"] and store.shred_pan_evidence(30, now=later) == 0


def test_retention_floor_twelve_months(store):
    pol = Policy.from_dict(raw(), ROOT / "policies")
    d = Engine(pol).evaluate(ev(Channel.EMAIL, text="hello", event_type="outbound_mail"))
    d.severity = __import__("dlp.models", fromlist=["Severity"]).Severity.LOW
    iid, _ = store.record(d)
    until = dt.datetime.fromisoformat(str(store.get(iid)["retention_until"]).replace(" ", "T"))
    assert until - dt.datetime.now(dt.timezone.utc) > dt.timedelta(days=364)


# ---------------------------------------------------------------------------- 12.10.7 response workflow
def test_response_checklist_gates_closure(client, app):
    client.post("/api/dev/load-fixtures", headers=H("sam"), json={"compliance_demo": False})
    items = client.get("/api/incidents?q=R-PCI-020&limit=50", headers=H("ana")).json["items"]
    iid = next(i["id"] for i in items if i["channel"] == "cloud")
    inc = client.get(f"/api/incidents/{iid}", headers=H("ana")).json
    assert len(inc["checklist"]) == 4 and "PCI-DSS-4.0.1:12.10.7" in inc["compliance"]
    st = lambda s: client.post(f"/api/incidents/{iid}/status", headers=H("ana"),  # noqa: E731
                               json={"status": s, "resolution": "moved into CDE vault"})
    r = st("resolved")
    assert r.status_code == 400 and "checklist" in r.json["error"]
    assert client.post(f"/api/incidents/{iid}/checklist", headers=H("ana"), json={"index": 0, "done": True}).status_code == 400
    assert client.post(f"/api/incidents/{iid}/checklist", headers=H("val"), json={"index": 0, "done": True,
                                                                                   "note": "x"}).status_code == 403
    assert client.post(f"/api/incidents/{iid}/checklist", headers=H("ana"), json={"index": 9, "done": True,
                                                                                   "note": "x"}).status_code == 400
    for i, note in enumerate(["migrated to s3://acme-cde-vault, source deleted", "no SAD found with the PAN",
                              "came from finance export job #42", "export job now writes to the CDE only"]):
        assert client.post(f"/api/incidents/{iid}/checklist", headers=H("ana"),
                           json={"index": i, "done": True, "note": note}).status_code == 200
    assert accept_all(client.get(f"/api/incidents/{iid}", headers=H("ana")).json["checklist"])
    assert st("resolved").status_code == 200
    log = client.get("/api/audit?action=incident.checklist", headers=H("aud")).json["entries"]
    assert len(log) == 4 and log[0]["actor"] == "ana" and log[0]["detail"]["origin"]["ip"]


def accept_all(items):
    return all(c["done"] and c["by"] and c["at"] and c["note"] for c in items)


def test_false_positive_closes_without_checklist(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"), json={"compliance_demo": False})
    iid = client.get("/api/incidents?q=R-PCI-020&limit=1", headers=H("ana")).json["items"][0]["id"]
    r = client.post(f"/api/incidents/{iid}/status", headers=H("ana"),
                    json={"status": "false_positive", "resolution": "synthetic test card in a QA bucket"})
    assert r.status_code == 200


# ---------------------------------------------------------------------------- compliance report / evidence pack
def test_pci_report_rbac_and_content(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    assert client.get("/api/compliance/pci", headers=H("ana")).status_code == 403
    r = client.get("/api/compliance/pci", headers=H("aud"))
    assert r.status_code == 200
    rep = r.json
    assert rep["standard"]["version"] == "4.0.1" and "not an attestation" in rep["disclaimer"]
    by = {c["requirement"]: c for c in rep["controls"]}
    for req in ("3.4.1", "8.2.8", "8.3.4", "8.3.6", "8.3.7", "10.5.1", "12.5.2", "12.10.7", "7.2.4"):
        assert req in by, req
    assert by["3.4.1"]["status"] == by["8.3.4"]["status"] == by["10.5.1"]["status"] == "PASS"
    assert by["12.10.7"]["status"] == "PASS"                                  # compliance_fixup closes playbooks
    assert by["3.3.1 (discovery)"]["status"] == "PASS"
    assert by["7.2.4"]["status"] == "PASS"
    assert by["8.4.1 / 8.4.2 / 8.5.1"]["status"] == "ACTION"                  # dev allows static test tokens
    locs = {x["location"] for x in rep["discovery"]["pan_outside_cde"]}
    assert "azblob://acmestore/finance" in locs and not any("acme-cde" in l for l in locs)
    assert rep["discovery"]["sad"]["incidents"] == 2


def test_pci_evidence_csv_and_audit(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/compliance/pci.csv", headers=H("aud"))
    assert r.status_code == 200 and "pci-dss-4.0.1-evidence" in r.headers["Content-Disposition"]
    text = r.data.decode()
    assert text.startswith("standard,PCI DSS v4.0.1") and "12.10.7" in text and "azblob://acmestore/finance" in text
    assert client.get("/api/audit?action=report.export", headers=H("aud")).json["entries"][0]["target"] == "pci-evidence.csv"


# ---------------------------------------------------------------------------- Req 8 (console accounts)
def test_req8_parameters():
    assert acct.MAX_FAILURES <= 10 and acct.LOCK_MINUTES >= 30 and acct.PASSWORD_HISTORY >= 4
    assert acct.SessionPolicy().idle_minutes <= 15 and Settings().session_idle_minutes <= 15
    assert "letters and digits" in " ".join(mfa.password_problems("Only-Letters-Here-Now", "x"))
    assert "letters and digits" in " ".join(mfa.password_problems("1234567890-12345", "x"))


def test_production_rejects_long_idle_timeout(monkeypatch):
    s = Settings(env="production", database_url="postgresql://x/y", evidence_keys=[Fernet.generate_key()],
                 local_accounts=True, require_mfa=True, allow_static_human_tokens=False, session_idle_minutes=30)
    with pytest.raises(ConfigError, match="8.2.8"):
        s.validate()


@pytest.fixture
def F(client, app):
    return Flow(client, app)


def test_lockout_is_thirty_minutes(F, app):
    F.enroll()
    for _ in range(acct.MAX_FAILURES):
        F.post("/api/auth/login", {"username": "carol@acme.example", "password": "wrong-password-1"})
    until = dt.datetime.fromisoformat(F.acc._user("carol@acme.example")["locked_until"])
    assert until - dt.datetime.now(dt.timezone.utc) > dt.timedelta(minutes=29)


def test_password_history_last_four(F):
    sess, _, _ = F.enroll()
    pws = [PW + "-a1", PW + "-b2", PW + "-c3"]
    cur = PW
    for p in pws:
        assert F.post("/api/auth/password", {"current": cur, "new": p}, sess).status_code == 200
        cur = p
    for reused in [PW] + pws[:-1]:
        r = F.post("/api/auth/password", {"current": cur, "new": reused}, sess)
        assert r.status_code == 400 and "last 4" in r.json["error"], reused
    assert F.post("/api/auth/password", {"current": cur, "new": PW + "-d4"}, sess).status_code == 200
    # PW is now 5 passwords back -> allowed again
    assert F.post("/api/auth/password", {"current": PW + "-d4", "new": PW}, sess).status_code == 200


def test_idle_timeout_fifteen_minutes(F, client, app):
    sess, _, _ = F.enroll()
    _age(app, sess, last_seen=ago(minutes=16))
    assert client.get("/api/me", headers={"Authorization": f"Bearer {sess}"}).status_code == 401


def test_inactive_accounts_disabled(F, app):
    F.enroll("old@acme.example")
    F.enroll("new@acme.example")
    app.config["DB"].execute("UPDATE console_users SET last_login_at = ? WHERE username = ?",
                             (ago(days=91), "old@acme.example"))
    out = F.acc.disable_inactive()
    assert "old@acme.example" in out and "new@acme.example" not in out
    assert F.acc._user("old@acme.example")["disabled"]
    assert any(e["detail"].get("reason", "").startswith("inactive") for e in
               app.config["STORE"].audit_entries(50, None, "user.disable"))


def test_access_review(client, app):
    s = client.get("/api/admin/access-review", headers=H("sam")).json
    assert s["overdue"] and s["last_review_at"] is None
    assert client.post("/api/admin/access-review", headers=H("sam"), json={"note": "ok"}).status_code == 400
    r = client.post("/api/admin/access-review", headers=H("sam"),
                    json={"note": "all accounts confirmed with their managers"}).json
    assert not r["overdue"] and r["last_reviewer"] == "sam"
    e = app.config["STORE"].audit_entries(5, None, "access.review")[0]
    assert e["detail"]["accounts"] is not None
    assert client.get("/api/admin/access-review", headers=H("ana")).status_code == 403


def test_service_token_expiry(tmp_path):
    from dlp.rbac import Directory, token_hash
    d = Directory({"old.svc": {"roles": ["ingest_service"], "token_sha256": token_hash("t1"), "expires": "2020-01-01"},
                   "new.svc": {"roles": ["ingest_service"], "token_sha256": token_hash("t2"),
                               "expires": (dt.date.today() + dt.timedelta(days=30)).isoformat()}})
    assert d.authenticate("t1") is None and d.authenticate("t2").username == "new.svc"


# ---------------------------------------------------------------------------- Req 10 (audit)
def test_audit_origin_system_start_and_audit_reads(client, app):
    st = app.config["STORE"]
    assert st.audit_entries(500, None, "system.start")
    client.get("/api/audit", headers=H("aud"))
    e = st.audit_entries(5, None, "audit.read")[0]
    assert e["actor"] == "aud" and e["detail"]["origin"]["ip"] == "127.0.0.1"


def test_audit_streamed_to_log(store, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="dlp.audit"):
        store.audit("tester", "x.test", "t", k=1)
    rec = [r for r in caplog.records if r.name == "dlp.audit"]
    assert rec and rec[-1].fields["audit"]["action"] == "x.test"


def test_control_failure_and_restoration_documented(svc, P):
    svc.set_connector_available(Channel.EMAIL, False, P("sam"), "gateway TLS cert expired")
    svc.set_connector_available(Channel.EMAIL, True, P("sam"), "", cause="expired certificate",
                                remediation="renewed cert; added expiry alert at 30 days")
    acts = [e["action"] for e in svc.store.audit_entries(20)]
    assert "control.failure" in acts and "control.restored" in acts
    g = svc.store.gaps()[0]
    assert g["cause"] == "expired certificate" and g["remediation"].startswith("renewed")
