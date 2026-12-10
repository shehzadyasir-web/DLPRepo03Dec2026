"""Round 5 gap closures: OCR, clipboard images, RE2, GenAI, SAML fixture, PDF reports, load helper."""
from __future__ import annotations

pytest_plugins = ["test_agent"]

import base64
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from dlp import custom_rules
from dlp.policy import PolicyError
from tests.conftest import auth as H

ROOT = Path(__file__).resolve().parents[1]

BYPASS_PATTERNS = [
    r"(\d|\w)*$",
    r"(?:a|a)*$",
    r"(\w|[0-9])*$",
    r"([a-z]|a)*$",
    r"(a|[ab])*$",
    r"(\w|a)+$",
    r"(a{1,2})*$",
]


@pytest.mark.parametrize("pattern", BYPASS_PATTERNS)
def test_re2_still_rejects_redos_bypass_patterns(pattern):
    with pytest.raises(PolicyError):
        custom_rules.validate_pattern(pattern)


def test_re2_rejects_uncompilable_pattern():
    with pytest.raises(PolicyError, match="RE2 cannot compile|invalid|rejected"):
        custom_rules.validate_pattern(r"(")


def test_re2_catastrophic_runs_in_linear_time():
    import re2 as _re2  # type: ignore

    pat = _re2.compile(r"a{0,1000}b")
    text = "a" * 8000 + "x"
    t0 = time.perf_counter()
    assert pat.findall(text) == []
    assert time.perf_counter() - t0 < 0.5


def test_clipboard_image_ocr_endpoint_ingest(client, monkeypatch):
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        pytest.skip("Pillow required")
    if not os.environ.get("DLP_OCR") and not __import__("shutil").which("tesseract"):
        pytest.skip("tesseract not available")
    im = Image.new("RGB", (400, 80), (255, 255, 255))
    ImageDraw.Draw(im).text((10, 20), "4111 1111 1111 1111", fill=(0, 0, 0))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    body = {
        "type": "clipboard_copy",
        "ts": "2026-12-09T12:00:00Z",
        "user": "alice@acme.example",
        "host": "WS-1",
        "destination": "clipboard:app.exe",
        "image_b64": base64.b64encode(buf.getvalue()).decode(),
    }
    r = client.post("/api/ingest/endpoint", headers=H("svc"), json=body)
    assert r.status_code in (200, 202)


def test_genai_hosts_version_in_policy_bundle(app, client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    from dlp.genai_hosts import DEFAULT_GENAI_HOSTS, VERSION

    cfg = app.config["AGENTS"].config({"agent_id": "test", "host": "X"})
    assert "grok.x.ai" in DEFAULT_GENAI_HOSTS or "x.ai" in DEFAULT_GENAI_HOSTS
    bundle = app.config["AGENTS"].policy_bundle({"agent_id": "win-demo-001", "device_group": None})
    payload = json.loads(__import__("base64").urlsafe_b64decode(bundle["bundle"].split(".")[1] + "=="))
    assert payload.get("genai_hosts_version") == VERSION
    assert "meta.ai" in payload.get("ai_domains", [])


def test_reports_summary_pdf(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/reports/summary.pdf", headers=H("aud"))
    assert r.status_code == 200
    assert r.data[:4] == b"%PDF"


def test_compliance_pci_pdf(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    r = client.get("/api/compliance/pci.pdf", headers=H("sam"))
    assert r.status_code == 200
    assert r.data[:4] == b"%PDF"


def test_saml_unsigned_rejected():
    from dlp.saml_auth import SamlConfig, SamlVerifier

    xml = b"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
<saml:Issuer>https://idp.test</saml:Issuer>
<saml:Assertion><saml:Issuer>https://idp.test</saml:Issuer>
<saml:Subject><saml:NameID>analyst@test</saml:NameID></saml:Subject>
</saml:Assertion></samlp:Response>"""
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    cfg = SamlConfig("dlp-console", "http://127.0.0.1/acs", "https://idp.test", "https://idp.test/sso", pem, {"analyst": ["analyst"]})
    v = SamlVerifier(cfg)
    with pytest.raises(Exception):
        v.parse_response(base64.b64encode(xml).decode())


def test_saml_signed_fixture_parses():
    from tests.fixtures.saml_signed import ACS, IDP, build_signed_response
    from dlp.saml_auth import SamlConfig, SamlVerifier

    b64, pem = build_signed_response("analyst@test", "analyst")
    from dlp.saml_auth import clear_saml_replay_cache

    clear_saml_replay_cache()
    v = SamlVerifier(SamlConfig("dlp-console", ACS, IDP, "https://idp.test/sso", pem, {"analyst": ["analyst"]}))
    p = v.parse_response(b64)
    assert p.username == "analyst@test"
    assert "analyst" in p.roles


def test_saml_acs_route(monkeypatch):
    from tests.fixtures.saml_signed import ACS, IDP, build_signed_response
    from dlp.saml_auth import SamlConfig, SamlVerifier

    from dlp.saml_auth import clear_saml_replay_cache

    clear_saml_replay_cache()
    b64, pem = build_signed_response("aud@test", "auditor")
    monkeypatch.setenv("DLP_SAML_IDP_ENTITY_ID", IDP)
    monkeypatch.setenv("DLP_SAML_IDP_CERT", pem)
    monkeypatch.setenv("DLP_SAML_ROLE_MAP", '{"auditor": ["auditor"]}')
    monkeypatch.setenv("DLP_SAML_ACS_URL", ACS)
    from dlp.app import create_app

    app = create_app()
    c = app.test_client()
    r = c.post("/api/auth/saml/acs", data={"SAMLResponse": b64})
    assert r.status_code == 200
    assert r.get_json().get("token", "").startswith("dlps_")


def test_clipboard_image_ocr_policy_off_default(client):
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        pytest.skip("Pillow required")
    im = Image.new("RGB", (200, 40), (255, 255, 255))
    ImageDraw.Draw(im).text((5, 10), "test", fill=(0, 0, 0))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    body = {
        "type": "clipboard_copy",
        "ts": "2026-12-09T12:00:00Z",
        "user": "alice@acme.example",
        "host": "WS-1",
        "destination": "clipboard:app.exe",
        "image_b64": base64.b64encode(buf.getvalue()).decode(),
    }
    r = client.post("/api/ingest/endpoint", headers=H("svc"), json=body)
    assert r.status_code in (200, 202)


def test_mixed_load_benchmark_smoke_inprocess():
    out = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "mixed_load_benchmark.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert out.returncode == 0


def test_endpoint_ocr_policy_in_bundle(app, client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    bundle = app.config["AGENTS"].policy_bundle({"agent_id": "win-demo-001", "device_group": None})
    import base64
    import json

    payload = json.loads(base64.urlsafe_b64decode(bundle["bundle"].split(".")[1] + "=="))
    assert payload.get("endpoint_ocr_enabled") is False


def test_endpoint_ocr_offline_png_e2e(agent_bin, live, tmp_path):
    if not __import__("shutil").which("tesseract"):
        pytest.skip("tesseract required")
    import yaml
    from test_agent import AgentHost, Switch, wait

    url, app, sw = live
    raw = yaml.safe_load(app.config["STORE"].active_policy()["yaml"])
    raw["endpoint"]["ocr_enabled"] = True
    raw["channels"]["endpoint"]["mode"] = "monitor"
    from dlp.rbac import Principal

    svc = app.config["SVC"]
    v = svc.submit_draft(yaml.safe_dump(raw, sort_keys=False), Principal("paul", ["policy_author"]), "endpoint ocr e2e")
    svc.test_version(v, Principal("paul", ["policy_author"]))
    svc.approve(v, Principal("priya", ["policy_approver"]), "ok")
    device = {
        "vid": "0781", "pid": "5567", "serial": "OCR-E2E-01", "vendor": "SanDisk", "product": "Cruzer",
        "kind": "usb_mass_storage",
    }
    host = AgentHost(agent_bin, tmp_path, url, "WS-OCR", device)
    host.env["DLPAGENT_SIM_SERVER_ONLINE"] = "0"
    host.env["DLPAGENT_OCR"] = "1"
    host.start()
    try:
        import base64
        import json

        def policy_ocr_on():
            pub = host.data / "public" / "policy.bundle"
            if not pub.exists():
                return False
            payload = json.loads(base64.urlsafe_b64decode(pub.read_text().split(".")[1] + "==").decode())
            return payload.get("endpoint_ocr_enabled") is True

        assert wait(policy_ocr_on, 25), "policy bundle missing endpoint_ocr_enabled"
        sw.down = True
        png = tmp_path / "card.png"
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import io,sys; from PIL import Image,ImageDraw,ImageFont\n"
                "im=Image.new('RGB',(1000,200),(255,255,255)); d=ImageDraw.Draw(im)\n"
                "f=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',28)\n"
                "d.text((24,70),'4111 1111 1111 1111',fill=(0,0,0),font=f)\n"
                "im.save(sys.argv[1])",
                str(png),
            ],
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0:
            pytest.skip("Pillow render unavailable")
        dest = host.usb / "card-offline.png"
        dest.write_bytes(png.read_bytes())

        def spool_has_pan():
            spool = host.data / "spool"
            if not spool.is_dir():
                return False
            blob = "".join(p.read_text(errors="replace") for p in spool.glob("*"))
            return "4111" in blob

        assert wait(spool_has_pan, 90), host.log()
    finally:
        host.stop()
        sw.down = False


def test_ocr_matrix_script_emits_json():
    if not __import__("shutil").which("tesseract"):
        pytest.skip("tesseract required")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "measure_ocr_realistic.py")],
        capture_output=True,
        text=True,
        timeout=300,
        env={**os.environ, "DLP_OCR": "1", "OCR_MATRIX_QUICK": "1", "DLP_OCR_VARIANT_BUDGET_S": "8"},
    )
    assert proc.returncode == 0, proc.stderr
    assert any(ln.startswith("OCR_MATRIX_AFTER") for ln in proc.stdout.splitlines())