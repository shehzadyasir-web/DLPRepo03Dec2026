"""Playwright: DataWarden logo + wordmark on login and sidebar (light/dark)."""
from __future__ import annotations

import os
import shutil
import socket
import threading
from pathlib import Path

import pytest
import yaml

pw = pytest.importorskip("playwright.sync_api")
CHROME = os.environ.get("DLP_E2E_CHROME") or shutil.which("google-chrome") or shutil.which("chromium")
ROOT = Path(__file__).resolve().parents[1]
ART = Path(os.environ.get("DLP_BRAND_SCREENSHOT_DIR", "/tmp/dlp-brand-screens"))
pytestmark = pytest.mark.skipif(not CHROME, reason="no Chrome/Chromium for browser tests")


@pytest.fixture(scope="module")
def react_stack(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.rbac import token_hash
    from conftest import USERS, CHANNEL_SCOPE

    os.environ["DLP_LEGACY_CONSOLE"] = "0"
    os.environ["DLP_PYTEST_STATIC_TOKENS"] = "1"
    tmp = tmp_path_factory.mktemp("brand-ui")
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}"), **({"channels": CHANNEL_SCOPE[n]}
                                                                         if n in CHANNEL_SCOPE else {})}
             for n, r in USERS.items()}
    up = tmp / "users.yaml"
    up.write_text(yaml.safe_dump({"users": users}))
    app = create_app(f"sqlite:///{tmp / 'b.sqlite3'}", up, tmp / "data", dev_mode=True)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


def _save(page, name: str):
    ART.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(ART / name), full_page=True)


def test_login_and_sidebar_branding_light_dark(react_stack):
    base = react_stack
    with pw.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(base + "/")
        assert page.locator('img[alt="DataWarden"]').first.is_visible()
        assert page.title() == "DataWarden"
        _save(page, "datawarden-login-light.png")
        page.evaluate("""() => {
            document.documentElement.classList.add('dark');
            localStorage.setItem('dlp-theme', 'dark');
        }""")
        _save(page, "datawarden-login-dark.png")
        page.evaluate("""(tok) => sessionStorage.setItem('dlp_session', tok)""", "tok-sam")
        page.reload()
        page.wait_for_selector("aside.sidebar")
        assert page.locator('aside img[alt="DataWarden"]').is_visible()
        _save(page, "datawarden-sidebar-light.png")
        page.locator("header.top-bar button").filter(has_text="Theme").click()
        page.wait_for_timeout(300)
        _save(page, "datawarden-sidebar-dark.png")
        browser.close()


def test_mfa_issuer_datawarden():
    from dlp.mfa import otpauth_uri

    assert "DataWarden" in otpauth_uri("alice@acme.example", "GEZDGNBVGY3TQOJQ")