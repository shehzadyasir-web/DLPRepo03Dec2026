"""Browser end-to-end MFA in the web console (headless Chrome): first sign-in with a temporary password,
forced password change, authenticator enrollment, recovery codes, step-up before revealing evidence,
second sign-in with a TOTP code (wrong code rejected), and creating a user from the Users tab.
Runs with static human tokens disabled, exactly like production.
"""
from __future__ import annotations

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
NEW_PW = "Blue-Lantern-Harbor-42"


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    from werkzeug.serving import make_server
    from dlp import mfa
    from dlp.app import SYSTEM, create_app
    from dlp.config import Settings
    tmp = tmp_path_factory.mktemp("mfa")
    s = Settings.from_env({**os.environ, "DLP_ALLOW_STATIC_HUMAN_TOKENS": "0", "DLP_USERS_FILE": str(tmp / "none.yaml"),
                           "DLP_DATA_DIR": str(tmp), "DLP_LEGACY_CONSOLE": "1"})
    app = create_app(f"sqlite:///{tmp / 'mfa.sqlite3'}", settings=s)
    svc, acc = app.config["SVC"], app.config["ACCOUNTS"]
    for ch, raw in svc.corpus():
        svc.ingest(ch, raw, SYSTEM)
    temp = acc.create_user("ivy@acme.example", ["investigator", "admin"], [], "test")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state = {"temp": temp}

    def code():                                       # next valid TOTP window, without sleeping
        u = acc._user("ivy@acme.example")
        t = ((u["totp_last_step"] or 0) + 1) * 30 + 1
        acc.clock = lambda: t
        return mfa.totp(state["secret"], t)
    state["code"] = code
    yield f"http://127.0.0.1:{port}", app, state
    srv.shutdown()


@pytest.fixture(scope="module")
def page():
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = b.new_page(viewport={"width": 1400, "height": 1000})
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.on("console", lambda m: pg.errors.append(m.text) if "Content Security Policy" in m.text else None)
        yield pg
        b.close()


def test_1_first_sign_in_enroll_and_recovery_codes(stack, page):
    base, app, st = stack
    page.goto(base + "/")
    expect(page.locator("#pw-form")).to_be_visible()
    expect(page.locator("#token-form")).to_be_hidden()               # no bearer-token sign-in for humans
    expect(page.locator("#dev-users")).to_be_hidden()
    page.fill("#lg-user", "ivy@acme.example")
    page.fill("#lg-pass", st["temp"])
    page.click("#pw-form button")
    expect(page.locator("#newpw-form")).to_be_visible()
    page.fill("#np-1", NEW_PW)
    page.fill("#np-2", NEW_PW + "x")
    page.click("#newpw-form button")
    expect(page.locator("#login-error")).to_contain_text("do not match")
    page.fill("#np-2", NEW_PW)
    page.click("#newpw-form button")
    expect(page.locator("#enroll-box")).to_be_visible()
    st["secret"] = page.locator("#enroll-secret").inner_text().replace(" ", "")
    assert re.fullmatch(r"[A-Z2-7]{32}", st["secret"])
    assert page.locator("#enroll-uri").get_attribute("href").startswith("otpauth://totp/")
    page.fill("#enroll-code", "000000")
    page.click("#enroll-form button")
    expect(page.locator("#login-error")).to_contain_text("did not match")
    page.fill("#enroll-code", st["code"]())
    page.click("#enroll-form button")
    expect(page.locator("#codes-box")).to_be_visible()
    codes = page.locator("#codes-list").inner_text().split()
    assert len(codes) == 10 and all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{8}", c) for c in codes)
    st["codes"] = codes
    page.click("#codes-done")
    expect(page.locator("#who")).to_contain_text("ivy@acme.example")
    expect(page.locator("#who .pill")).to_have_text("MFA")
    expect(page.locator('#tabs button[data-tab="users"]')).to_be_visible()


def test_2_step_up_before_revealing_evidence(stack, page):
    base, app, st = stack
    db = app.config["DB"]
    db.execute("UPDATE console_sessions SET mfa_at = '2000-01-01T00:00:00+00:00' WHERE kind = 'full'")
    page.click('#tabs button[data-tab="incidents"]')
    page.locator("#inc-body tr").first.click()
    page.fill('input[placeholder="justification (audited)"]', "case 4471 legal review")
    page.click("button:has-text('Reveal')")
    expect(page.locator("#stepup")).to_be_visible()                  # fresh MFA demanded
    page.fill("#stepup-code", "111111")
    page.click("#stepup-ok")
    expect(page.locator("#stepup-err")).not_to_be_empty()
    page.fill("#stepup-code", st["code"]())
    page.click("#stepup-ok")
    expect(page.locator("#stepup")).to_be_hidden()
    expect(page.locator("pre.evidence")).to_be_visible()             # original action retried and succeeded
    page.click("#d-close")


def test_3_create_user_from_users_tab(stack, page):
    page.click('#tabs button[data-tab="users"]')
    expect(page.locator("#u-body tr")).to_have_count(1)
    page.fill("#u-name", "new.analyst@acme.example")
    page.check('#u-roles input[value="analyst"]')
    page.click("#u-create button")
    expect(page.locator("#u-result")).to_contain_text("Temporary password (shown once)")
    expect(page.locator("#u-body tr")).to_have_count(2)
    expect(page.locator("#u-body")).to_contain_text("pending")       # MFA not yet enrolled


def test_4_sign_in_again_with_totp(stack, page):
    base, app, st = stack
    page.click("text=Sign out")
    expect(page.locator("#pw-form")).to_be_visible()
    page.fill("#lg-user", "ivy@acme.example")
    page.fill("#lg-pass", NEW_PW)
    page.click("#pw-form button")
    expect(page.locator("#mfa-form")).to_be_visible()
    page.fill("#mfa-code", "123456")
    page.click("#mfa-form button[type=submit]")
    expect(page.locator("#login-error")).to_contain_text("invalid")
    page.fill("#mfa-code", st["code"]())
    page.click("#mfa-form button[type=submit]")
    expect(page.locator("#who")).to_contain_text("ivy@acme.example")
    assert page.errors == []


def test_5_recovery_code_sign_in(stack, page):
    base, app, st = stack
    page.click("text=Sign out")
    page.fill("#lg-user", "ivy@acme.example")
    page.fill("#lg-pass", NEW_PW)
    page.click("#pw-form button")
    page.click("#mfa-toggle")
    page.fill("#mfa-recovery", st["codes"][0])
    page.click("#mfa-form button[type=submit]")
    expect(page.locator("#who")).to_contain_text("ivy@acme.example")
    acts = [e["action"] for e in app.config["STORE"].audit_entries(300)]
    assert "auth.recovery_code_used" in acts and "user.mfa_enrolled" in acts and "auth.step_up" in acts
