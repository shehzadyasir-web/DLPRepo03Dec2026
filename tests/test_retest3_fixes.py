"""E2E regressions from independent retest #3 of PR #32 @ 70cfb13."""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import urllib.request

import pytest

from dlp import custom_rules
from dlp.policy import PolicyError
from tests.conftest import auth as H

pytest_plugins = ["test_dlpd_contract_parity"]

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
DLPD = ROOT / "services" / "dlpd"


def _post_json(url: str, path: str, body: dict, headers: dict) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url + path, data=data, headers={**headers, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return r.status, json.loads(r.read().decode())


def test_dlpd_enforce_blocks_pan_query_string_bypass(client, dlpd_url):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    pol = """
org:
  internal_domains: [acme.example, corp.acme.example]
"""
    body = {
        "channel": "network",
        "event_type": "http_upload",
        "protocol": "https",
        "content_text": "card 4111111111111111",
        "attributes": {"url": "http://upload.partner-ext.net/upload?next=acme.example"},
    }
    code, res = _post_json(dlpd_url, "/api/enforce/decide", body, H("svc"))
    assert code == 200
    assert res.get("action") == "block"


@pytest.mark.parametrize(
    "pattern",
    [
        r"(\d|\w)*$",
        r"(?:a|a)*$",
        r"(\w|[0-9])*$",
        r"([a-z]|a)*$",
        r"(a|[ab])*$",
        r"(\w|a)+$",
        r"(a{1,2})*$",
    ],
)
def test_redos_guard_rejects_bypass_patterns(pattern):
    with pytest.raises(PolicyError, match="ReDoS|alternation|unsafe|nested"):
        custom_rules.validate_pattern(pattern)


def test_compliance_stable_3h_fake_clock_with_policy_activation(app, client, monkeypatch, store):
    from dlp.agents import summarize

    client.post("/api/dev/load-fixtures", headers=H("sam"))
    base = dt.datetime(2026, 12, 9, 12, 0, tzinfo=dt.timezone.utc)
    agents = app.config["AGENTS"]
    hb = app.config.get("DEMO_HEARTBEAT")
    if hb:
        hb._enabled = True  # noqa: SLF001

    lines: list[str] = []

    def tick(t: dt.datetime) -> dict:
        iso = t.isoformat(timespec="seconds")
        monkeypatch.setattr("dlp.agents._now", lambda t=t: t)
        monkeypatch.setattr("dlp.agents.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.store.utcnow", lambda iso=iso: iso)
        monkeypatch.setattr("dlp.demo_heartbeat.utcnow", lambda iso=iso: iso)
        if hb:
            hb.tick()
        agents.check_stale()
        return client.get("/api/compliance/pci", headers=H("sam")).json

    pci0 = tick(base)
    lines.append(f"t+0m pci={pci0['pass_rate_pct']}")

    # Mid-run policy activation (new serial); demo heartbeat should follow on next tick.
    mid = base + dt.timedelta(hours=1)
    monkeypatch.setattr("dlp.agents._now", lambda: mid)
    monkeypatch.setattr("dlp.agents.utcnow", lambda: mid.isoformat(timespec="seconds"))
    monkeypatch.setattr("dlp.store.utcnow", lambda: mid.isoformat(timespec="seconds"))
    monkeypatch.setattr("dlp.demo_heartbeat.utcnow", lambda: mid.isoformat(timespec="seconds"))
    raw = (store.active_policy() or {}).get("yaml") or ""
    v = store.add_policy_version(raw, "sam", comment="retest3 re-activate")
    store.activate_policy(v, "sam")
    if hb:
        hb.tick()
    agents.check_stale()

    for hrs in (1, 2, 3):
        pci = tick(base + dt.timedelta(hours=hrs))
        lines.append(f"t+{hrs}h pci={pci['pass_rate_pct']}")
        gaps = [g for g in store.gaps() if not g.get("resolved_at")]
        ctl = {c["requirement"]: c["status"] for c in pci["controls"]}
        assert not gaps
        assert ctl.get("10.7.2 / 10.7.3") == "PASS"
        assert pci["pass_rate_pct"] == pci0["pass_rate_pct"] == 100.0
        assert summarize(agents.list())["stale"] == 1

    print("COMPLIANCE_STABILITY_3H", " | ".join(lines))


def test_policy_stale_summary_matches_open_gaps(app, client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    data = client.get("/api/agents", headers=H("sam")).json
    summary_stale = int(data["summary"].get("policy_stale", 0))
    gap_n = app.config["AGENTS"].policy_stale_gap_count()
    assert summary_stale == gap_n


def test_doc_fingerprint_demo_memo_excerpt_and_embedded(client, app, store, svc):
    from dlp.doc_fingerprint import index_from_bytes, match_document

    memo = (
        "Line1 confidential demo memo\n"
        "Line2 transfer amount MYR 50000\n"
        "Line3 beneficiary routing XYZ\n"
        "Line4 internal approval ref 44\n"
    )
    idx = index_from_bytes(memo.encode())
    excerpt_2of3 = "\n".join(memo.splitlines()[1:3])
    assert match_document(excerpt_2of3, idx)
    edited = memo.replace("MYR 50000", "MYR 51000")
    assert match_document(edited, idx)
    wrapper = "prefix noise\n" + memo + "\nsuffix noise"
    assert match_document(wrapper, idx)


def test_mykad_no_kp_context():
    from dlp.detectors import detect_my_mykad

    assert detect_my_mykad("No. K/P 880101145566 holder")


def test_ingest_network_json_array_returns_400(client):
    r = client.post(
        "/api/ingest/network",
        headers=H("svc"),
        data=json.dumps([{"source": "proxy", "ts": "2026-12-09T12:00:00Z"}]),
    )
    assert r.status_code == 400


def test_health_dist_contains_degraded_styles():
    bundles = list((ROOT / "dlp/web/dist/assets").glob("index-*.js"))
    assert bundles, "built console missing"
    text = bundles[0].read_text(errors="ignore")
    assert "status-degraded" in text


def test_go_external_destination_bypass_suite():
    out = subprocess.run(
        ["go", "test", "./internal/enforce/", "-run", "TestExternal|TestCreditCard|TestEvil", "-count=1", "-v"],
        cwd=DLPD,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    measured = [ln for ln in out.stdout.splitlines() if ln.startswith("--- PASS")]
    print("BYPASS_TESTS", len(measured), measured)
    assert len(measured) >= 4