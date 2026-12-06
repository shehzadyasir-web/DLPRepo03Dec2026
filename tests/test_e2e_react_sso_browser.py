"""React console SSO (OIDC + PKCE) — same flow as legacy, DLP_LEGACY_CONSOLE=0."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import threading

import pytest

pw = pytest.importorskip("playwright.sync_api")
CHROME = os.environ.get("DLP_E2E_CHROME") or shutil.which("google-chrome") or shutil.which("chromium")
pytestmark = pytest.mark.skipif(not CHROME, reason="no Chrome/Chromium for browser tests")
expect = pw.expect


@pytest.fixture(scope="module")
def react_sso_stack(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.config import Settings
    from mock_idp import MockIdP

    idp = MockIdP(audience="dlp-console")
    tmp = tmp_path_factory.mktemp("react-sso")
    s = Settings.from_env({
        **os.environ,
        "DLP_OIDC_ISSUER": idp.issuer,
        "DLP_OIDC_CLIENT_ID": "dlp-console",
        "DLP_OIDC_ROLE_MAP": json.dumps({"dlp-analyst": ["analyst"]}),
        "DLP_DATA_DIR": str(tmp),
        "DLP_USERS_FILE": str(tmp / "none.yaml"),
        "DLP_LEGACY_CONSOLE": "0",
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "0",
        "DLP_LOCAL_ACCOUNTS": "0",
    })
    app = create_app(f"sqlite:///{tmp / 'sso.sqlite3'}", settings=s)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}", idp
    srv.shutdown()
    idp.close()


@pytest.fixture
def page():
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = b.new_page(viewport={"width": 1440, "height": 900})
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        yield pg
        b.close()


def test_react_sso_login_with_pkce(react_sso_stack, page):
    base, idp = react_sso_stack
    seen = {}
    page.on("request", lambda r: seen.setdefault("authorize", r.url) if "/authorize" in r.url else None)
    page.on("request", lambda r: seen.setdefault("token_body", r.post_data) if r.url.endswith("/token") else None)
    page.goto(base + "/")
    expect(page.locator("#sso-login")).to_be_visible()
    expect(page.locator("#pw-form")).to_be_hidden()
    page.click("#sso-login")
    expect(page.get_by_role("heading", name="Overview")).to_be_visible(timeout=20_000)
    assert "code_challenge_method=S256" in seen.get("authorize", "")
    assert "code_verifier=" in seen.get("token_body", "")
    assert page.url == base + "/"
    expect(page.locator(".sidebar")).to_contain_text("sso.analyst@acme.example")
    assert page.errors == []


def test_react_forged_sso_state_refused(react_sso_stack, page):
    base, idp = react_sso_stack
    before = idp.token_requests
    page.goto(base + "/?code=stolen-code&state=attacker-state")
    expect(page.locator("#login-error")).to_contain_text(re.compile("state mismatch", re.I))
    assert idp.token_requests == before