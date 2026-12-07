"""Playwright smoke + optional UI snapshots for the React console restyle."""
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
UI_DIR = ROOT / "docs" / "ui"
pytestmark = pytest.mark.skipif(not CHROME, reason="no Chrome/Chromium for browser tests")
expect = pw.expect

PAGES = [
    ("after-overview.png", "/"),
    ("after-incidents-drawer.png", "/incidents"),
    ("after-reports.png", "/reports"),
    ("after-policy.png", "/policy"),
    ("after-detection-builder.png", "/detection"),
    ("after-agents.png", "/agents"),
    ("after-connectors.png", "/connectors"),
    ("after-compliance.png", "/compliance"),
    ("after-audit.png", "/audit"),
    ("after-users.png", "/users"),
    ("after-health.png", "/health"),
]


@pytest.fixture(scope="module")
def react_stack(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp.app import create_app
    from dlp.rbac import token_hash
    from conftest import USERS, CHANNEL_SCOPE

    prev_legacy = os.environ.get("DLP_LEGACY_CONSOLE")
    os.environ["DLP_LEGACY_CONSOLE"] = "0"
    os.environ["DLP_PYTEST_STATIC_TOKENS"] = "1"
    tmp = tmp_path_factory.mktemp("react-ui")
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}"), **({"channels": CHANNEL_SCOPE[n]}
                                                                         if n in CHANNEL_SCOPE else {})}
             for n, r in USERS.items()}
    up = tmp / "users.yaml"
    up.write_text(yaml.safe_dump({"users": users}))
    app = create_app(f"sqlite:///{tmp / 'ui.sqlite3'}", up, tmp / "data", dev_mode=True)
    with app.test_client() as c:
        c.post("/api/dev/load-fixtures", headers={"Authorization": "Bearer tok-sam"},
               environ_base={"REMOTE_ADDR": "127.0.0.1"})
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    if prev_legacy is None:
        os.environ.pop("DLP_LEGACY_CONSOLE", None)
    else:
        os.environ["DLP_LEGACY_CONSOLE"] = prev_legacy


@pytest.fixture
def page():
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = b.new_page(viewport={"width": 1440, "height": 900})
        yield pg
        b.close()


def _auth(page, base: str):
    page.goto(base + "/")
    page.evaluate("""(tok) => sessionStorage.setItem('dlp_session', tok)""", "tok-sam")
    page.reload()


def _snap(page, name: str):
    if os.environ.get("DLP_UI_SNAPSHOT") != "1":
        return
    UI_DIR.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(UI_DIR / name), full_page=True)


def test_recharts_in_production_bundle():
    bundles = list((ROOT / "dlp/web/dist/assets").glob("index-*.js"))
    assert bundles, "built console missing"
    assert "recharts" in bundles[0].read_text(errors="ignore")


def test_health_page_shows_degraded_connector_amber(react_stack, page):
    base = react_stack

    def _health(route):
        route.fulfill(
            json={
                "connectors": [
                    {
                        "connector": "endpoint-agent",
                        "channel": "endpoint",
                        "available": True,
                        "degraded": True,
                        "detail": "degraded: 9/10 fresh",
                    }
                ],
                "database": {"dialect": "sqlite"},
                "policy_service": {"available": True},
            },
        )

    page.route("**/api/health", _health)
    _auth(page, base)
    page.goto(base + "/health")
    page.wait_for_timeout(600)
    pill = page.locator("table.grid tbody tr", has_text="endpoint-agent").locator(".pill.status-degraded")
    expect(pill).to_be_visible(timeout=10_000)
    expect(pill).to_contain_text("degraded")


def test_overview_renders_with_static_token(react_stack, page):
    base = react_stack
    _auth(page, base)
    page.goto(base + "/")
    expect(page.get_by_role("heading", name="Overview")).to_be_visible(timeout=20_000)
    expect(page.get_by_text("Organisation risk score")).to_be_visible()
    _snap(page, "after-overview.png")


@pytest.fixture(scope="module")
def react_mfa_stack(tmp_path_factory):
    """React console (DLP_LEGACY_CONSOLE=0) with password+MFA login — no static bearer tokens."""
    from werkzeug.serving import make_server
    from dlp import mfa
    from dlp.app import create_app
    from dlp.config import Settings

    tmp = tmp_path_factory.mktemp("react-mfa")
    s = Settings.from_env({
        **os.environ,
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "0",
        "DLP_USERS_FILE": str(tmp / "none.yaml"),
        "DLP_DATA_DIR": str(tmp),
        "DLP_LEGACY_CONSOLE": "0",
    })
    app = create_app(f"sqlite:///{tmp / 'mfa.sqlite3'}", settings=s)
    acc = app.config["ACCOUNTS"]
    temp_pw = acc.create_user("mfa.react@acme.example", ["admin"], [], "e2e-react-mfa")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state = {"temp_pw": temp_pw, "session_pw": "Violet-Bridge-MFA-77"}

    def enroll_and_get_code():
        with app.test_client() as c:
            r = c.post("/api/auth/login", json={"username": "mfa.react@acme.example", "password": temp_pw})
            body = r.get_json()
            assert body["status"] == "password_change_required"
            r = c.post(
                "/api/auth/login",
                json={"username": "mfa.react@acme.example", "password": temp_pw, "new_password": state["session_pw"]},
            )
            body = r.get_json()
            assert body["status"] == "enroll_required"
            et = body["enroll_token"]
            start = c.post("/api/auth/mfa/enroll/start", headers={"Authorization": f"Bearer {et}"}).get_json()
            secret = start["secret"].replace(" ", "")
            acc.clock = lambda: 31
            code = mfa.totp(secret, acc.clock())
            fin = c.post(
                "/api/auth/mfa/enroll/finish",
                json={"code": code},
                headers={"Authorization": f"Bearer {et}"},
            ).get_json()
            assert fin.get("session_token")
            state["secret"] = secret
            return code

    enroll_and_get_code()

    def next_code():
        u = acc._user("mfa.react@acme.example")
        t = ((u.get("totp_last_step") or 0) + 1) * 30 + 1
        acc.clock = lambda: t
        return mfa.totp(state["secret"], t)

    state["code"] = next_code
    yield f"http://127.0.0.1:{port}", state
    srv.shutdown()


def test_react_console_mfa_sign_in(react_mfa_stack, page):
    """Password + TOTP through React login shell (parity with legacy MFA e2e, without DLP_LEGACY_CONSOLE)."""
    base, st = react_mfa_stack
    page.goto(base + "/")
    expect(page.locator("#pw-form")).to_be_visible()
    page.fill("#lg-user", "mfa.react@acme.example")
    page.fill("#lg-pass", st["session_pw"])
    page.click("#pw-form button[type=submit]")
    expect(page.locator("#mfa-form")).to_be_visible()
    page.locator("#mfa-form input[inputmode=numeric]").fill(st["code"]())
    page.click("#mfa-form button[type=submit]")
    expect(page.get_by_role("heading", name="Overview")).to_be_visible(timeout=15_000)


def test_login_layout(react_stack, page):
    base = react_stack
    page.goto(base + "/")
    page.evaluate("() => sessionStorage.clear()")
    page.reload()
    expect(page.locator("#pw-form")).to_be_visible()
    expect(page.locator("#lg-user")).to_be_visible()
    _snap(page, "after-login.png")


@pytest.mark.skipif(os.environ.get("DLP_UI_SNAPSHOT") != "1", reason="set DLP_UI_SNAPSHOT=1 to capture PNGs")
def test_capture_all_console_pages(react_stack, page):
    base = react_stack
    _auth(page, base)
    for fname, path in PAGES:
        page.goto(base + path)
        page.wait_for_timeout(400)
        if path == "/incidents":
            row = page.locator("table.grid tbody tr").first
            if row.count():
                row.click()
                page.wait_for_timeout(300)
        _snap(page, fname)
    page.goto(base + "/")
    page.evaluate("() => { localStorage.setItem('dlp-theme', 'dark'); document.documentElement.classList.add('dark'); }")
    page.reload()
    page.wait_for_timeout(400)
    _snap(page, "after-overview-dark.png")
    page.goto(base + "/incidents")
    page.wait_for_timeout(400)
    if page.locator("table.grid tbody tr").first.count():
        page.locator("table.grid tbody tr").first.click()
    _snap(page, "after-incidents-dark.png")