"""OPT-IN live check against the public DLP test site https://dlptest.com/https-post/ (needs internet).

    DLP_LIVE_DLPTEST=1 python -m pytest tests/test_live_dlptest.py      # optional: DLP_LIVE_OUT=<dir> for screenshots

Same real stack as test_extension_browser.py: Chromium + MV3 extension + Go agent as native host + DLP server, endpoint
channel in enforce mode in a throwaway test profile. SYNTHETIC data only (test card numbers, an invalid SSN). Each case
checks whether the data actually left the browser by watching requests to dlptest.com's POST endpoint and the site's
"Received" message, so an alert alone is not treated as prevention.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

if os.environ.get("DLP_LIVE_DLPTEST") != "1":
    pytest.skip("live internet test: set DLP_LIVE_DLPTEST=1", allow_module_level=True)

from test_agent import live  # noqa: E402,F401
from test_extension_browser import stack  # noqa: E402,F401

URL = "https://dlptest.com/https-post/"
POST = "/api/http-post/"
CARD = "Visa 4111 1111 1111 1111 exp 12/28 MasterCard 5555-5555-5555-4444"
SSN = "Employee SSN 078-05-1120, DOB 1970-01-01"
OUT = Path(os.environ["DLP_LIVE_OUT"]) if os.environ.get("DLP_LIVE_OUT") else None
RESULTS: list[dict] = []


def open_page(stack):
    pg = stack["ctx"].new_page()
    sent: list[bytes] = []
    pg.on("request", lambda r: sent.append(r.post_data_buffer or b"") if POST in r.url and r.method == "POST" else None)
    pg.goto(URL, wait_until="domcontentloaded", timeout=45000)
    pg.wait_for_timeout(1500)                    # content script + native host ping
    return pg, sent


def dialog(pg, name, timeout=12000):
    """Return the DLP verdict shown (or None) and dismiss the dialog (OK for block, Cancel otherwise)."""
    try:
        pg.locator("[data-dlp-dialog]").first.wait_for(state="attached", timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    v = pg.locator("[data-dlp-dialog]").first.get_attribute("data-dlp-dialog")
    if OUT:
        OUT.mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(OUT / f"{name}.png"))
    pg.locator("[data-dlp-dialog] button").last.click() if v == "block" else \
        pg.locator("[data-dlp-dialog] button").first.click()
    return v


def received(pg, form):
    return "Received" in pg.locator(f"form[data-post-test={form}]").inner_text()


def record(case, verdict, reached):
    RESULTS.append({"case": case, "dlp_verdict": verdict or "none", "reached_dlptest": reached})
    if OUT:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "results.json").write_text(json.dumps(RESULTS, indent=2))


def paste(pg, text):
    pg.click("#pt-message")
    pg.evaluate("t => navigator.clipboard.writeText(t)", text)
    pg.keyboard.press("Control+V")


def submit_text(pg):
    pg.locator("form[data-post-test=text] button[type=submit]").click()


@pytest.mark.parametrize("name,text,needle", [("card", CARD, "4111"), ("ssn", SSN, "078-05-1120")])
def test_paste_sensitive_blocked(stack, name, text, needle):
    pg, sent = open_page(stack)
    paste(pg, text)
    v = dialog(pg, f"paste-{name}")
    pg.wait_for_timeout(500)
    if pg.input_value("#pt-message"):
        submit_text(pg)
        pg.wait_for_timeout(3000)
    reached = any(needle.encode() in b for b in sent) or received(pg, "text")
    record(f"paste {name}", v, reached)
    pg.close()
    assert v == "block" and not reached


def test_typed_card_blocked(stack):
    pg, sent = open_page(stack)
    pg.fill("#pt-message", CARD)                 # typed, not pasted
    submit_text(pg)
    v = dialog(pg, "typed-card")
    pg.wait_for_timeout(3000)
    reached = any(b"4111" in b for b in sent) or received(pg, "text")
    record("typed card", v, reached)
    pg.close()
    assert v == "block" and not reached


@pytest.mark.parametrize("how", ["typed", "pasted"])
def test_harmless_text_sent(stack, how):
    pg, sent = open_page(stack)
    text = f"{how} note: the review is on Monday"
    if how == "typed":
        pg.fill("#pt-message", text)
    else:
        paste(pg, text)
        end = time.time() + 8
        while time.time() < end and pg.input_value("#pt-message") != text:
            time.sleep(0.2)
    submit_text(pg)
    v = dialog(pg, f"{how}-harmless", 3000)
    end = time.time() + 10
    while time.time() < end and not received(pg, "text"):
        time.sleep(0.2)
    reached = any(b"review is on Monday" in b for b in sent) and received(pg, "text")
    record(f"{how} harmless text", v, reached)
    pg.close()
    assert v is None and reached


@pytest.mark.parametrize("name,body,sensitive", [
    ("cards.csv", "name,card\nTest User,4111 1111 1111 1111\nTest Two,5555-5555-5555-4444\n", True),
    ("agenda.txt", "Agenda: 10:00 standup, 11:00 design review", False)])
def test_upload(stack, tmp_path, name, body, sensitive):
    f = tmp_path / name
    f.write_text(body)
    pg, sent = open_page(stack)
    pg.set_input_files("#pt-file", str(f))
    v = dialog(pg, f"upload-{name}", 12000 if sensitive else 3000)
    btn = pg.locator("form[data-post-test=file] button[type=submit]")
    end = time.time() + (2 if sensitive else 10)
    while time.time() < end and not btn.is_enabled():
        time.sleep(0.2)
    if btn.is_enabled():                         # the site keeps its own file list and enables Submit when it has one
        btn.click()
        end = time.time() + 10
        while time.time() < end and not received(pg, "file"):
            time.sleep(0.2)
    reached = bool(sent) and received(pg, "file")   # multipart bodies are not exposed: count POSTs + site reply
    record(f"upload {name}", v, reached)
    pg.close()
    assert (v == "block" and not reached) if sensitive else (v is None and reached)


def test_incidents_recorded(stack):
    st = stack["app"].config["STORE"]
    want = {("browser_paste", "blocked"), ("browser_form", "blocked"), ("browser_upload", "blocked")}
    end = time.time() + 20
    got: set = set()
    while time.time() < end and not want <= got:
        got = {(i["event_type"], i["outcome"]) for i in (st.get(x["id"]) for x in st.list_incidents(limit=200)["items"])
               if i["channel"] == "endpoint"}
        time.sleep(0.5)
    assert want <= got, got
