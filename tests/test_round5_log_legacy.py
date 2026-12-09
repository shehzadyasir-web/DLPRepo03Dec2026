"""Round 5 items i (log monitor) and j (legacy document extraction)."""
from __future__ import annotations

import time
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from dlp import extract as X
from dlp.legacy_extract import extract_legacy
from dlp.log_monitor import LogMonitorService
from tests.conftest import auth as H

CARD = "4111 1111 1111 1111"
ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "legacy"


def _ole_bytes(text: str) -> bytes:
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512 + text.encode()


def _ensure_fixtures():
    FIX.mkdir(parents=True, exist_ok=True)
    (FIX / "sample.rtf").write_text("{\\rtf1 Card " + CARD + "}", encoding="utf-8")
    (FIX / "sample.eml").write_bytes(f"Subject: pay\r\n\r\n{CARD}\r\n".encode())
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("content.xml", f"<text:p>{CARD}</text:p>")
    (FIX / "sample.odt").write_bytes(buf.getvalue())
    (FIX / "sample.doc").write_bytes(_ole_bytes("MS Word stub " + CARD))
    (FIX / "sample.xls").write_bytes(_ole_bytes("Excel stub " + CARD))
    (FIX / "sample.ppt").write_bytes(_ole_bytes("PPT stub " + CARD))
    (FIX / "sample.msg").write_bytes(_ole_bytes("Outlook " + CARD))


@pytest.fixture(scope="module", autouse=True)
def legacy_fixtures():
    _ensure_fixtures()


@pytest.mark.parametrize("name", ["sample.rtf", "sample.odt", "sample.eml", "sample.doc", "sample.xls", "sample.ppt", "sample.msg"])
def test_legacy_fixture_pan_detected(name):
    data = (FIX / name).read_bytes()
    text, err = extract_legacy(name, data)
    assert text and CARD.replace(" ", "") in text.replace(" ", "").replace("-", "")
    got = X.extract(name, data)
    assert got.text and "4111" in got.text
    from dlp.detectors import detect_credit_card

    assert detect_credit_card(got.text or "")


def test_log_monitor_growing_log_incident_latency(client, tmp_path, monkeypatch):
    """Append PAN to a growing log; measure seconds until incident appears."""
    log = tmp_path / "app.log"
    log.write_text("start\n", encoding="utf-8")
    pol_path = ROOT / "policies" / "default.yaml"
    import yaml

    raw = yaml.safe_load(pol_path.read_text(encoding="utf-8"))
    raw.setdefault("endpoint", {})["log_monitor"] = {
        "enabled": True,
        "integrity_enabled": True,
        "paths": [str(log)],
        "excludes": [],
    }
    app = client.application
    with app.app_context():
        svc = app.config["SVC"]
        store = app.config["STORE"]
        ingest_hits = []

        def ingest_cb(path, line_no, masked, kind):
            from dlp.models import Channel
            from dlp.rbac import Principal
            from dlp.store import utcnow

            ev = {
                "type": "log_sensitive_data",
                "id": f"log-e2e-{line_no}",
                "ts": utcnow(),
                "user": "erin@acme.example",
                "host": "WS-TEST",
                "os": "linux",
                "destination": f"log:{path}",
                "content": masked,
                "log_path": str(path),
                "log_line": line_no,
                "match_kind": kind,
            }
            out = svc.ingest(Channel.ENDPOINT, ev, Principal("test", ["ingest_service"], []))
            ingest_hits.append(out)

        lm = LogMonitorService(store, lambda: type("Pol", (), {"raw": raw})(), tmp_path, ingest_cb=ingest_cb)
        t0 = time.perf_counter()
        with log.open("a", encoding="utf-8") as fh:
            for _ in range(30):
                fh.write("noise line\n")
                fh.flush()
                lm.tick()
            fh.write(f"payment {CARD}\n")
            fh.flush()
        deadline = t0 + 15
        found = False
        while time.perf_counter() < deadline:
            lm.tick()
            r = client.get("/api/incidents?event_type=log_sensitive_data&limit=5", headers=H("sam"))
            if r.status_code == 200 and r.get_json().get("items"):
                found = True
                break
            time.sleep(0.25)
        elapsed = time.perf_counter() - t0
        assert found, "no log_sensitive_data incident within deadline"
        assert elapsed < 10.0, f"incident latency {elapsed:.3f}s exceeds 10s budget"
        print(f"log_incident_latency_sec {elapsed:.3f}")


def test_log_truncation_tamper_audit(client, tmp_path):
    app = client.application
    store = app.config["STORE"]
    with app.app_context():
        log = tmp_path / "watch.log"
        log.write_text("x\n" * 200, encoding="utf-8")
        raw = {"endpoint": {"log_monitor": {"enabled": False, "integrity_enabled": True, "paths": [str(log)]}}}
        lm = LogMonitorService(store, lambda: type("Pol", (), {"raw": raw})(), tmp_path, ingest_cb=lambda *a: None)
        lm.tick()
        log.write_text("short\n", encoding="utf-8")
        lm.tick()
        rows = store.db.execute(
            "SELECT 1 FROM audit_log WHERE action = ? AND lower(detail_json) LIKE ? ORDER BY seq DESC LIMIT 5",
            ("agent.tamper", "%truncated%"),
        )
        assert rows, "expected log_integrity tamper audit after truncation"


def test_incidents_filter_log_sensitive_data(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    body = {
        "type": "log_sensitive_data",
        "ts": "2026-12-09T18:00:00Z",
        "user": "erin@acme.example",
        "host": "WS-1",
        "destination": "log:/var/log/app.log",
        "content": f"logged PAN {CARD}",
        "log_path": "/var/log/app.log",
        "log_line": 42,
    }
    r = client.post("/api/ingest/endpoint", headers=H("svc"), json=body)
    assert r.status_code in (200, 202)
    listed = client.get("/api/incidents?event_type=log_sensitive_data&limit=20", headers=H("sam"))
    assert listed.status_code == 200
    assert any(i.get("event_type") == "log_sensitive_data" for i in listed.get_json().get("items", []))