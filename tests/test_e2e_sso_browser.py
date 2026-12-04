"""Browser end-to-end SSO: the console's real OIDC Authorization Code + PKCE flow against the mock IdP.

Proves: SSO-only deployments hide the token form; the browser sends an S256 code challenge, exchanges the
code with the verifier (the IdP rejects a wrong verifier), the access token is accepted by the API with the
mapped role, the code/state are removed from the address bar, and a forged state is refused.
"""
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
def stack(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.config import Settings
    from mock_idp import MockIdP
    idp = MockIdP(audience="dlp-console")
    tmp = tmp_path_factory.mktemp("sso")
    s = Settings.from_env({**os.environ, "DLP_OIDC_ISSUER": idp.issuer, "DLP_OIDC_CLIENT_ID": "dlp-console",
                           "DLP_OIDC_ROLE_MAP": json.dumps({"dlp-analyst": ["analyst"]}),
                           "DLP_DATA_DIR": str(tmp), "DLP_USERS_FILE": str(tmp / "none.yaml"),
                           "DLP_LEGACY_CONSOLE": "1"})   # SSO e2e targets legacy login chrome (#sso-login)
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
        pg = b.new_page()
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.on("console", lambda m: pg.errors.append(m.text) if "Content Security Policy" in m.text else None)
        yield pg
        b.close()


def test_sso_login_with_pkce(stack, page):
    base, idp = stack
    seen = {}
    page.on("request", lambda r: seen.setdefault("authorize", r.url) if "/authorize" in r.url else None)
    page.on("request", lambda r: seen.setdefault("token_body", r.post_data) if r.url.endswith("/token") else None)
    page.goto(base + "/")
    expect(page.locator("#sso-login")).to_be_visible()
    expect(page.locator("#token-form")).to_be_hidden()             # no static tokens configured -> SSO only
    expect(page.locator("#tabs")).to_be_hidden()                   # nothing visible before sign-in
    page.click("#sso-login")
    expect(page.locator("#who")).to_contain_text("sso.analyst@acme.example")
    assert "code_challenge_method=S256" in seen["authorize"] and "code_challenge=" in seen["authorize"]
    assert "code_verifier=" in seen["token_body"] and "grant_type=authorization_code" in seen["token_body"]
    assert page.url == base + "/"                                   # code + state stripped from the address bar
    expect(page.locator("#who")).to_contain_text("analyst")
    assert page.locator('#tabs button[data-tab="reports"]').is_visible()
    assert page.locator('#tabs button[data-tab="audit"]').is_hidden()     # analyst: no audit permission
    expect(page.locator("#ov-tiles .tile").first).to_be_visible()   # API accepted the SSO access token (overview is the landing page)
    assert page.errors == []


def test_forged_state_is_refused(stack, page):
    base, idp = stack
    before = idp.token_requests
    page.goto(base + "/?code=stolen-code&state=attacker-state")
    expect(page.locator("#login-error")).to_contain_text(re.compile("state mismatch", re.I))
    assert idp.token_requests == before                             # never reached the token endpoint
    assert page.locator("#tabs").is_hidden()


def test_idp_rejects_wrong_verifier(stack):
    """Server-side check of the mock IdP itself, so the browser test above is meaningful."""
    import urllib.parse
    import urllib.request
    base, idp = stack
    q = {"response_type": "code", "client_id": "dlp-console", "redirect_uri": base + "/", "scope": "openid",
         "state": "s", "code_challenge": "abc", "code_challenge_method": "S256"}

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(idp.issuer + "/authorize?" + urllib.parse.urlencode(q))
    except urllib.error.HTTPError as e:
        loc = e.headers["Location"]
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": base + "/",
                                   "client_id": "dlp-console", "code_verifier": "wrong"}).encode()
    with pytest.raises(urllib.error.HTTPError) as ei:
        urllib.request.urlopen(idp.issuer + "/token", data=data)
    assert ei.value.code == 400
