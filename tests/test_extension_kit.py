"""extension/deploy/make_kit.py: enterprise force-install kit for Chrome and Edge."""
from __future__ import annotations

import importlib.util
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("make_kit", ROOT / "extension" / "deploy" / "make_kit.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)
EXT_ID = (ROOT / "extension" / "KEY_ID.txt").read_text().strip()
VERSION = json.loads((ROOT / "extension" / "manifest.json").read_text())["version"]
UPD, CRX = "https://dlp.example.test/ext/updates.xml", "https://dlp.example.test/ext/company-dlp.crx"


@pytest.fixture
def out(tmp_path):
    assert kit.main(["--update-url", UPD, "--crx-url", CRX, "--out", str(tmp_path)]) == 0
    return tmp_path


def test_update_manifest(out):
    root = ET.parse(out / "updates.xml").getroot()
    ns = {"g": "http://www.google.com/update2/response"}
    app = root.find("g:app", ns)
    assert app.get("appid") == EXT_ID
    uc = app.find("g:updatecheck", ns)
    assert uc.get("codebase") == CRX and uc.get("version") == VERSION


@pytest.mark.parametrize("browser,base", [("chrome", r"Policies\Google\Chrome"), ("edge", r"Policies\Microsoft\Edge")])
def test_policy_reg_files(out, browser, base):
    t = (out / f"{browser}-policy.reg").read_text()
    assert t.startswith("Windows Registry Editor Version 5.00")
    assert f"{base}\\ExtensionInstallForcelist]" in t and f'"1"="{EXT_ID};{UPD}"' in t
    assert '"1"="com.acme.dlp"' in t                          # native host the agent registers
    line = next(l for l in t.splitlines() if l.startswith('"ExtensionSettings"='))
    raw = line.split("=", 1)[1][1:-1].replace('\\"', '"').replace("\\\\", "\\")
    s = json.loads(raw)[EXT_ID]
    assert s["installation_mode"] == "force_installed" and s["update_url"] == UPD
    assert b"\r\n" in (out / f"{browser}-policy.reg").read_bytes()   # regedit expects CRLF


def test_rollback_removes_everything_the_policy_adds(out):
    r = (out / "remove-policy.reg").read_text()
    for base in kit.BROWSERS.values():
        assert f"[-HKEY_LOCAL_MACHINE\\{base}\\ExtensionInstallForcelist]" in r
        assert f"[-HKEY_LOCAL_MACHINE\\{base}\\NativeMessagingAllowlist]" in r
    assert r.count('"ExtensionSettings"=-') == 2


def test_intune_values_and_readme(out):
    j = json.loads((out / "intune-edge.json").read_text())
    assert j["policies"]["ExtensionInstallForcelist"] == [f"{EXT_ID};{UPD}"]
    assert EXT_ID in (out / "README.txt").read_text()


def test_background_fail_open_emits_host_timeout():
    js = (ROOT / "extension" / "background.js").read_text()
    assert "15000" in js and "reportMissed" in js and "host_timeout" in js
    assert 'type: "missed"' in js or "type:\"missed\"" in js


def test_http_urls_are_refused(tmp_path):
    with pytest.raises(SystemExit, match="HTTPS"):
        kit.main(["--update-url", "http://x/updates.xml", "--crx-url", CRX, "--out", str(tmp_path)])
