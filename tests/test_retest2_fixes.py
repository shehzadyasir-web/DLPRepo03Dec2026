"""E2E regressions from independent retest #2 of PR #29 @ 0dc6861."""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import urllib.request

import pytest

pytest_plugins = ["test_dlpd_contract_parity"]

from dlp import custom_rules
from dlp.policy import PolicyError
from tests.conftest import auth as H

ROOT = os.path.join(os.path.dirname(__file__), "..")
DLPD = os.path.join(ROOT, "services", "dlpd")


def _post_json(url: str, path: str, body: dict, headers: dict) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url + path, data=data, headers={**headers, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return r.status, json.loads(r.read().decode())


@pytest.mark.skipif(shutil.which("go") is None, reason="go not installed")
def test_dlpd_icap_matrix_subprocess():
    import shutil

    out = subprocess.run(
        ["go", "test", "./internal/icap/", "-run", "TestREQMODMatrix", "-count=1"],
        cwd=DLPD,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert out.returncode == 0, out.stdout + out.stderr


def test_dlpd_enforce_decide_content_text_blocks_pan(client, dlpd_url):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = {
        "channel": "network",
        "event_type": "http_upload",
        "protocol": "https",
        "content_text": "card 4111111111111111",
        "destination": "https://dropbox.com/upload",
    }
    code, res = _post_json(dlpd_url, "/api/enforce/decide", body, H("svc"))
    assert code == 200
    assert res.get("action") == "block"


def test_dlpd_enforce_decide_empty_network_skips_bytes_rule(client, dlpd_url):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = {"channel": "network", "event_type": "http_upload", "bytes_out": 0, "visibility": ""}
    code, res = _post_json(dlpd_url, "/api/enforce/decide", body, H("svc"))
    assert code == 200
    assert res.get("action") == "allow"
    assert "R-NET-007" not in (res.get("rules") or [])


def test_custom_rules_reject_optional_alternation_quantifier(client):
    bad = {"id": "CUST-BAD", "rule_type": "regex", "severity": "low", "action": "alert",
           "channels": ["email"], "spec": {"pattern": r"(a|a?)+$"}}
    with pytest.raises(PolicyError):
        custom_rules.normalize_rule(bad)
    r = client.post(
        "/api/policy/custom-rules/test",
        headers=H("paul"),
        json={"rule": bad, "text": "a" * 20 + "!"},
    )
    assert r.status_code == 400


def test_ingest_network_regex_timeout_fail_closed(client, app, store, svc, monkeypatch):
    """Evil pattern in policy YAML: evaluation must not 500; ingest records an incident."""
    import yaml

    raw = (store.active_policy() or {}).get("yaml") or ""
    pol = yaml.safe_load(raw) or {}
    ident = "cust_redos_e2e"
    pol.setdefault("identifiers", {})[ident] = {"pattern": r"(a|a?)+$"}
    pol.setdefault("rules", []).append({
        "id": "R-REDOS-E2E", "name": "redos e2e", "severity": "high", "action": "alert",
        "channels": ["network"], "when": {"identifiers": [ident], "min_matches": 1},
    })
    v = store.add_policy_version(yaml.safe_dump(pol), "sam", comment="redos e2e")
    store.activate_policy(v, "sam")
    monkeypatch.setattr("dlp.safe_regex.validate_pattern", lambda p: p.strip())
    body = "a" * 30_000 + "!"
    r = client.post(
        "/api/ingest/network",
        headers=H("svc"),
        data=json.dumps({
            "source": "proxy",
            "ts": "2026-12-07T12:00:00Z",
            "event_type": "http_upload",
            "body": body,
            "destination": "https://evil.example/up",
            "url": "https://evil.example/up",
        }),
    )
    assert r.status_code == 200
    items = store.list_incidents(limit=5)["items"]
    assert items


def test_demo_heartbeat_30m_all_frameworks_stable(app, client, monkeypatch):
    from dlp.agents import summarize

    client.post("/api/dev/load-fixtures", headers=H("sam"))
    base = dt.datetime(2026, 12, 7, 12, 0, tzinfo=dt.timezone.utc)

    def frameworks():
        return {
            "pci": client.get("/api/compliance/pci", headers=H("sam")).json,
            "pdpa": client.get("/api/compliance/pdpa", headers=H("sam")).json,
            "rmit": client.get("/api/compliance/rmit", headers=H("sam")).json,
        }

    def tick(t: dt.datetime):
        iso = t.isoformat(timespec="seconds")
        monkeypatch.setattr("dlp.agents._now", lambda t=t: t)
        monkeypatch.setattr("dlp.agents.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.store.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.demo_heartbeat.utcnow", lambda iso=iso: iso)
        hb = app.config.get("DEMO_HEARTBEAT")
        if hb:
            hb._enabled = True  # noqa: SLF001
            hb.tick()
        app.config["AGENTS"].check_stale()

    t0 = frameworks()
    lines = []
    tick(base)
    assert summarize(app.config["AGENTS"].list())["stale"] == 1
    s0 = summarize(app.config["AGENTS"].list())
    lines.append(
        f"t+0m stale={s0['stale']} pci={t0['pci'].get('pass_rate_pct')} "
        f"pdpa={t0['pdpa'].get('pass_rate_pct')} rmit={t0['rmit'].get('pass_rate_pct')}"
    )
    for mins in (5, 15, 30):
        tick(base + dt.timedelta(minutes=mins))
        now = frameworks()
        s = summarize(app.config["AGENTS"].list())
        lines.append(
            f"t+{mins}m stale={s['stale']} pci={now['pci'].get('pass_rate_pct')} "
            f"pdpa={now['pdpa'].get('pass_rate_pct')} rmit={now['rmit'].get('pass_rate_pct')}"
        )
        assert now["pci"]["pass_rate_pct"] == t0["pci"]["pass_rate_pct"]
        assert now["pci"]["summary"] == t0["pci"]["summary"]
        assert now["pdpa"]["pass_rate_pct"] == t0["pdpa"]["pass_rate_pct"]
        assert now["rmit"]["pass_rate_pct"] == t0["rmit"]["pass_rate_pct"]
        assert s["stale"] == 1
    print("COMPLIANCE_STABILITY_30M", " | ".join(lines))


def test_siem_env_destination_rebind_on_reload(app, db, tmp_path, monkeypatch):
    from dlp.siem import config_store
    from dlp.siem.forwarder import SiemForwarder

    port1, port2 = 44695, 33497
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", f"http://127.0.0.1:{port1}/audit")
    fwd = SiemForwarder(db, tmp_path)

    def url_for():
        row = next(r for r in config_store.list_destinations(db) if r["id"] == "env-audit-http")
        return row["config"]["url"]

    assert f":{port1}" in url_for()
    monkeypatch.setenv("DLP_AUDIT_FORWARD_URL", f"http://127.0.0.1:{port2}/audit")
    fwd.reload()
    assert f":{port2}" in url_for()


def test_mykad_bare_ic_kp_context():
    from dlp.detectors import detect_my_mykad

    assert detect_my_mykad("IC 880101145566")
    assert detect_my_mykad("KP 880101145566")
    assert detect_my_mykad("no kp 880101145566")


def test_eth_eip55_checksum_detected():
    from dlp.crypto_wallet import detect_eth_wallet

    addr = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert detect_eth_wallet(f"payout {addr}")


def test_doc_fingerprint_multi_chunk_partial_match():
    from dlp.doc_fingerprint import index_from_bytes, match_document

    lines = [f"confidential line {i} alpha beta gamma" for i in range(8)]
    body = "\n".join(lines).encode()
    idx = index_from_bytes(body)
    assert len(idx["chunks"]) > 1
    excerpt = "\n".join(lines[2:6])
    assert match_document(excerpt, idx)


def test_ingest_ndjson_malformed_returns_400(client, app):
    agents = app.config["AGENTS"]
    tok = agents.create_enrollment_token("ndjson", "eng", 1, 1, "sam")["token"]
    reg = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok, "agent_id": "ndjson-agent", "host": "HOST-ND"},
    )
    cred = reg.get_json()["credential"]
    r = client.post(
        "/api/ingest/endpoint",
        headers={"Authorization": f"Bearer {cred}"},
        data='{"event_type":"usb_mount"}\n{not-json\n',
    )
    assert r.status_code == 400


def test_dlpd_enforce_decide_empty_email_skips_quarantine(client, dlpd_url):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = {"channel": "email", "event_type": "message", "visibility": ""}
    code, res = _post_json(dlpd_url, "/api/enforce/decide", body, H("svc"))
    assert code == 200
    assert res.get("action") == "allow"
    assert "R-EMAIL-010" not in (res.get("rules") or [])