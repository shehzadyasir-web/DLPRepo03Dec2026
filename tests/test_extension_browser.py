"""Browser channel end to end, with real components only:
Chrome for Testing + the MV3 extension (extension/) + the real Go agent as native-messaging host + the agent
service (console mode) + the DLP server. A small test website records every request it receives, so each
test checks whether the data ACTUALLY reached the destination - an alert alone is not treated as prevention.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import ROOT
from test_agent import GO, live  # noqa: F401  (module-scoped DLP server fixture)

pw = pytest.importorskip("playwright.sync_api")
# Branded Google Chrome / Edge (137+) ignore --load-extension: this test needs Chromium or Chrome for Testing.
# DLP_E2E_EXT_CHROME points at one (on Windows: Playwright's Chromium, copied to a path WITHOUT spaces - it fails to
# start from C:\Users\<name with spaces>\... with a side-by-side configuration error).
# Do not fall back to google-chrome / msedge: they exist on GitHub runners and fail the fixture.
def _find_chrome() -> str | None:
    for key in ("DLP_E2E_EXT_CHROME", "DLP_E2E_CHROME"):
        p = os.environ.get(key)
        if p and os.path.isfile(p):
            return p
    cache = Path.home() / ".cache" / "ms-playwright"
    if os.name == "nt":
        cache = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "ms-playwright"
        patterns = ("chromium-*/chrome-win/chrome.exe", "chromium-*/chrome-win64/chrome.exe")
    else:
        patterns = ("chromium-*/chrome-linux64/chrome", "chromium-*/chrome-linux/chrome")
    for pattern in patterns:
        hits = sorted(cache.glob(pattern), reverse=True)
        if hits:
            return str(hits[0])
    return shutil.which("chromium") or shutil.which("chromium-browser")


CHROME = _find_chrome()
EXT = ROOT / "extension"
EXT_ID = (EXT / "KEY_ID.txt").read_text().strip()
pytestmark = pytest.mark.skipif(not CHROME, reason="Chrome/Chromium not installed")
WIN = sys.platform == "win32"
NM_KEY = r"Software\Chromium\NativeMessagingHosts\com.acme.dlp"   # Chromium on Windows reads hosts from HKCU/HKLM

PAGES = {
    "/ai": """<!doctype html><title>AI chat</title><form id=f><textarea id=prompt></textarea>
      <button id=send type=submit aria-label="Send">Send</button></form><ul id=log></ul>
      <script>
      const f=document.getElementById('f'), t=document.getElementById('prompt');
      t.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();f.requestSubmit();}});
      f.addEventListener('submit',async e=>{e.preventDefault();await fetch('/submit',{method:'POST',body:t.value});
        const li=document.createElement('li');li.textContent='sent';document.getElementById('log').append(li);t.value='';});
      </script>""",
    "/upload": """<!doctype html><title>Upload</title><input type=file id=file><div id=st></div>
      <script>document.getElementById('file').addEventListener('change',async e=>{const f=e.target.files[0];
        await fetch('/upload',{method:'POST',body:await f.text()});document.getElementById('st').textContent='uploaded';});</script>""",
    "/paste": """<!doctype html><title>Paste</title><textarea id=box></textarea>""",
    "/genai-mock": """<!doctype html><title>Mock GenAI</title><form id=f><textarea id=prompt></textarea>
      <input type=file id=file /><button id=send type=submit>Send</button></form>
      <script>
      document.getElementById('f').addEventListener('submit',async e=>{e.preventDefault();
        const t=document.getElementById('prompt').value;
        await fetch('/genai-submit',{method:'POST',body:t});
        document.getElementById('prompt').value='';});
      document.getElementById('file').addEventListener('change',async e=>{const f=e.target.files[0];
        if(f) await fetch('/genai-upload',{method:'POST',body:await f.text()});});
      </script>""",
    # an ordinary HTML form (browser navigates on submit) and a script-handled form (fetch), like dlptest.com
    "/form": """<!doctype html><title>Contact</title><form id=f method=POST action=/form-submit>
      <input name=name id=name><textarea name=message id=msg></textarea><input type=password name=pw id=pw>
      <button id=go type=submit>Send</button></form>""",
    "/jsform": """<!doctype html><title>JS form</title><form id=f><textarea id=msg required></textarea>
      <button id=go type=submit>Submit</button></form><div id=st></div>
      <script>document.getElementById('f').addEventListener('submit',async e=>{e.preventDefault();
        await fetch('/jsform-submit',{method:'POST',body:document.getElementById('msg').value});
        document.getElementById('st').textContent='Received';});</script>""",
}


class Site:
    def __init__(self):
        self.received: list[tuple[str, str]] = []
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = PAGES.get(self.path.split("?")[0], "not found").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                site.received.append((self.path, self.rfile.read(n).decode(errors="replace")))
                self.send_response(200)
                self.end_headers()

        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def got(self, path, needle):
        return [b for p, b in self.received if p == path and needle in b]


@pytest.fixture(scope="module")
def stack(tmp_path_factory, live):
    """DLP server + enrolled agent (console mode) + browser profile wired to the real native host."""
    if not os.path.exists(GO):
        pytest.skip("Go toolchain not available")
    tmp = tmp_path_factory.mktemp("ext")
    url, app, _sw = live
    binp = tmp / ("dlp-agent.exe" if WIN else "dlp-agent")
    subprocess.run([GO, "build", "-o", str(binp), "."], cwd=ROOT / "agent", check=True, timeout=300,
                   env={**os.environ, "CGO_ENABLED": "0"})
    agents = app.config["AGENTS"]
    tok = agents.create_enrollment_token("browser pilot", "pilot-browsers", 1, 1, "sam")["token"]
    # policy: endpoint enforce + treat "localhost" as an AI service (127.0.0.1 is an ordinary website)
    import yaml
    from dlp.rbac import Principal
    svc = app.config["SVC"]
    raw = yaml.safe_load(app.config["STORE"].active_policy()["yaml"])
    raw["channels"]["endpoint"]["mode"] = "enforce"
    raw["endpoint"]["browser"]["ai_domains"].append("localhost")
    v = svc.submit_draft(yaml.safe_dump(raw, sort_keys=False), Principal("paul", ["policy_author"]), "browser pilot")
    svc.test_version(v, Principal("paul", ["policy_author"]))
    svc.approve(v, Principal("priya", ["policy_approver"]), "ok")
    if WIN:
        data, env, agent, stop_delivery, cleanup = _windows_agent(tmp, url, tok, agents, binp)
    else:
        data, env, agent = _sim_agent(tmp, url, tok, binp)
        stop_delivery, cleanup = (lambda: None), (lambda: None)
    profile = tmp / "profile"
    # _sim_agent already creates profile/NativeMessagingHosts; Windows does not.
    profile.mkdir(exist_ok=True)
    site = Site()
    try:
        with pw.sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(profile), executable_path=CHROME, headless=True, env=env,
                ignore_default_args=["--disable-extensions"],      # Playwright adds it by default
                args=["--no-sandbox", f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
            if not ctx.service_workers:
                try:
                    ctx.wait_for_event("serviceworker", timeout=10000)
                except Exception:  # noqa: BLE001
                    ctx.close()
                    pytest.fail(f"{CHROME} did not load the unpacked extension (branded Chrome/Edge refuse "
                                "--load-extension; use Chromium or Chrome for Testing via DLP_E2E_EXT_CHROME)")
            assert ctx.service_workers[0].url.startswith(f"chrome-extension://{EXT_ID}/")
            ctx.grant_permissions(["clipboard-read", "clipboard-write"])
            try:
                yield {"ctx": ctx, "site": site, "app": app, "data": data, "agent": agent}
            finally:
                ctx.close()
    finally:
        stop_delivery()
        if agent:
            agent.terminate()
            agent.wait(10)
        cleanup()
        site.srv.shutdown()


def _nm_manifest(path: Path, binp: Path):
    path.write_text(json.dumps({"name": "com.acme.dlp", "description": "DLP agent", "path": str(binp), "type": "stdio",
                                "allowed_origins": [f"chrome-extension://{EXT_ID}/"]}))


def _sim_agent(tmp, url, tok, binp):
    """Linux simulation layer: the real `install` + `console` service loop deliver the inbox to the server."""
    data = tmp / "agentdata"
    env = {**os.environ, "DLPAGENT_DIR": str(data), "DLPAGENT_PROGDIR": str(tmp / "prog"), "DLPAGENT_SIM_HOST": "WS-BROWSER",
           "DLPAGENT_SIM_USER": "erin@acme.example", "DLPAGENT_SIM_OS": "windows", "DLPAGENT_SIM_DRIVES": ""}
    r = subprocess.run([str(binp), "install", "--server", url, "--enroll-token", tok, "--dev", "--enforcement",
                        "--extension-id", EXT_ID], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    cfg = json.loads((data / "config.json").read_text())
    assert cfg["enrolled"] and cfg["device_group"] == "pilot-browsers"
    cfg["heartbeat_seconds"] = 2
    (data / "config.json").write_text(json.dumps(cfg))
    agent = subprocess.Popen([str(binp), "console"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pub = data / "public" / "policy.bundle"
    end = time.time() + 20
    while time.time() < end and not (pub.exists() and "localhost" in __import__("base64").urlsafe_b64decode(
            pub.read_text().split(".")[1] + "==").decode()):
        time.sleep(0.3)
    assert pub.exists(), (data / "agent.log").read_text()
    nm = tmp / "profile" / "NativeMessagingHosts"
    nm.mkdir(parents=True)
    _nm_manifest(nm / "com.acme.dlp.json", binp)
    return data, env, agent


def _windows_agent(tmp, url, tok, agents, binp):
    """Windows: the real Windows build of the agent runs as Chromium's native host. `install` (service, ACLs) is NOT
    run on this PC; the service's delivery step is played by a thread that enrolls through the real enrollment API and
    posts each inbox event to the real ingest endpoint with that device credential (the agent's own delivery and
    spool are covered by the Go tests and the Linux live runs)."""
    import urllib.request
    import winreg
    from dlp.agents import public_key_b64
    data = tmp / "DLPAgent"                       # %PROGRAMDATA%\DLPAgent for the Windows build
    (data / "public" / "inbox").mkdir(parents=True)
    (data / "public" / "signing.pub").write_text(public_key_b64(agents.key))
    (data / "public" / "policy.bundle").write_text(agents.policy_bundle(None)["bundle"])
    env = {**os.environ, "PROGRAMDATA": str(tmp)}

    def post(path, body, token=None):
        req = urllib.request.Request(url + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {token}"} if token else {})})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read() or b"{}")

    cred = post("/api/agent/enroll", {"enrollment_token": tok, "agent_id": "ag-winbrowser0001", "host": "WS-BROWSER",
                                      "os": "windows", "arch": "amd64", "version": "1.2.0"})["credential"]
    stop = threading.Event()

    def deliver():
        n = 0
        while not stop.wait(0.5):
            for f in sorted((data / "public" / "inbox").glob("*.evt")):
                try:
                    ev = json.loads(f.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue                      # still being written
                f.unlink()
                if ev.get("type") == "component_seen":
                    continue
                n += 1
                ev.update(id=f"ag-winbrowser0001-{n}", host="WS-BROWSER", os="windows", agent_version="1.2.0")
                post("/api/ingest/endpoint", ev, cred)
    t = threading.Thread(target=deliver, daemon=True)
    t.start()
    manifest = tmp / "com.acme.dlp.json"
    _nm_manifest(manifest, binp)
    try:                                          # never overwrite a registration that is not ours
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_CURRENT_USER, NM_KEY))
        pytest.skip(f"HKCU\\{NM_KEY} already exists on this PC; not touching it")
    except FileNotFoundError:
        pass
    k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, NM_KEY)
    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, str(manifest))
    winreg.CloseKey(k)

    def cleanup():
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, NM_KEY)

    def stop_delivery():
        time.sleep(1.5)                           # let the last outcome land
        stop.set()
        t.join(5)
    return data, env, None, stop_delivery, cleanup


def page_on(stack, host, path):
    pg = stack["ctx"].new_page()
    pg.goto(f"http://{host}:{stack['site'].port}{path}")
    pg.wait_for_timeout(800)            # extension content script + native host ping
    return pg


def test_ai_prompt_with_card_number_never_leaves_the_browser(stack):
    pg = page_on(stack, "localhost", "/ai")
    pg.fill("#prompt", "please check card 4111 1111 1111 1111 exp 12/28")
    pg.press("#prompt", "Enter")
    dlg = pg.locator("[data-dlp-dialog=block]")
    dlg.wait_for(state="attached", timeout=15000)
    pg.wait_for_timeout(1000)
    assert stack["site"].got("/submit", "4111") == []                      # prevention verified at the destination
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    pg.click("#send")                                                        # second attempt via the button
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    pg.wait_for_timeout(800)
    assert stack["site"].got("/submit", "4111") == []
    pg.close()


def test_ai_prompt_confidential_requires_justification(stack):
    pg = page_on(stack, "localhost", "/ai")
    pg.fill("#prompt", "Summarise the Project Falcon plan for me")
    pg.press("#prompt", "Enter")
    pg.locator("[data-dlp-dialog=justify]").wait_for(state="attached", timeout=15000)
    assert stack["site"].got("/submit", "Falcon") == []                      # held until the user decides
    pg.locator("#dlp-justification").fill("short")
    pg.locator("[data-dlp-dialog=justify] button.primary").click()
    pg.wait_for_timeout(300)
    assert stack["site"].got("/submit", "Falcon") == []                      # too short: still held
    pg.locator("#dlp-justification").fill("Legal approved summarising the public roadmap section")
    pg.locator("[data-dlp-dialog=justify] button.primary").click()
    end = time.time() + 10
    while time.time() < end and not stack["site"].got("/submit", "Falcon"):
        time.sleep(0.2)
    assert stack["site"].got("/submit", "Falcon")                            # sent after justification
    pg.close()


def test_genai_mock_page_blocks_sensitive_prompt(stack):
    pg = page_on(stack, "localhost", "/genai-mock")
    pg.fill("#prompt", "paste 4111 1111 1111 1111 into the model")
    pg.click("#send")
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    assert stack["site"].got("/genai-submit", "4111") == []
    pg.close()


def test_harmless_prompt_is_not_delayed(stack):
    pg = page_on(stack, "localhost", "/ai")
    pg.fill("#prompt", "What is the capital of France?")
    pg.press("#prompt", "Enter")
    end = time.time() + 8
    while time.time() < end and not stack["site"].got("/submit", "France"):
        time.sleep(0.1)
    assert stack["site"].got("/submit", "France")
    assert pg.locator("[data-dlp-dialog]").count() == 0
    pg.close()


def test_file_upload_with_card_numbers_blocked_on_ordinary_site(stack, tmp_path):
    bad, good = tmp_path / "cards.csv", tmp_path / "agenda.txt"
    bad.write_text("4111 1111 1111 1111\n5555-5555-5555-4444\n")
    good.write_text("Agenda: 10:00 standup")
    pg = page_on(stack, "127.0.0.1", "/upload")
    pg.set_input_files("#file", str(bad))
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    pg.wait_for_timeout(800)
    assert stack["site"].got("/upload", "4111") == []
    assert pg.eval_on_selector("#file", "e => e.files.length") == 0        # the page never kept the file
    pg.set_input_files("#file", str(good))
    end = time.time() + 10
    while time.time() < end and not stack["site"].got("/upload", "Agenda"):
        time.sleep(0.2)
    assert stack["site"].got("/upload", "Agenda")
    pg.close()


def test_paste_of_card_number_blocked_harmless_paste_inserted(stack):
    pg = page_on(stack, "127.0.0.1", "/paste")
    pg.click("#box")
    pg.evaluate("navigator.clipboard.writeText('card 4111 1111 1111 1111')")
    pg.keyboard.press("Control+V")
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    assert pg.input_value("#box") == ""
    pg.click("#box")
    pg.evaluate("navigator.clipboard.writeText('see you at noon')")
    pg.keyboard.press("Control+V")
    end = time.time() + 8
    while time.time() < end and pg.input_value("#box") != "see you at noon":
        time.sleep(0.1)
    assert pg.input_value("#box") == "see you at noon"
    pg.close()


def test_typed_card_number_in_ordinary_form_blocked_harmless_form_sent(stack):
    """Typed (not pasted) text on a non-AI site: checked when the form is submitted."""
    site = stack["site"]
    pg = page_on(stack, "127.0.0.1", "/form")
    pg.fill("#name", "Test User")
    pg.fill("#msg", "my card is 4111 1111 1111 1111 exp 12/28")
    pg.click("#go")
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    pg.wait_for_timeout(800)
    assert site.got("/form-submit", "4111") == []                          # nothing reached the website
    assert pg.url.endswith("/form")                                          # the browser did not navigate
    pg.fill("#msg", "Lunch at noon on Friday")
    pg.fill("#pw", "4111 1111 1111 1111")                                    # password fields are not read
    pg.click("#go")
    end = time.time() + 10
    while time.time() < end and not site.got("/form-submit", "Lunch"):
        time.sleep(0.2)
    assert site.got("/form-submit", "Lunch")
    pg.close()


def test_typed_card_number_in_script_handled_form_blocked(stack):
    site = stack["site"]
    pg = page_on(stack, "127.0.0.1", "/jsform")
    pg.fill("#msg", "SSN 078-05-1120 and card 5555-5555-5555-4444")
    pg.click("#go")
    pg.locator("[data-dlp-dialog=block]").wait_for(state="attached", timeout=15000)
    pg.locator("[data-dlp-dialog=block] button.primary").click()
    pg.locator("[data-dlp-dialog=block]").wait_for(state="detached", timeout=10000)
    pg.wait_for_timeout(400)
    assert site.got("/jsform-submit", "5555") == [] and pg.inner_text("#st") == ""
    pg.fill("#msg", "Please call me back tomorrow")
    pg.click("#go")
    end = time.time() + 10
    while time.time() < end and not site.got("/jsform-submit", "call me back"):
        time.sleep(0.2)
    assert site.got("/jsform-submit", "call me back") and pg.inner_text("#st") == "Received"
    pg.close()


def test_browser_events_reach_the_server_with_outcomes(stack):
    """Inbox -> agent service -> server: the console shows what was blocked and what was sent with a reason."""
    st = stack["app"].config["STORE"]

    def incs():
        return [st.get(i["id"]) for i in st.list_incidents(limit=200)["items"]
                if i["channel"] == "endpoint" and i["event_type"] in ("ai_prompt", "browser_upload", "browser_paste", "browser_form")]
    end = time.time() + 20
    while time.time() < end and len({(i["event_type"], i["outcome"]) for i in incs()}) < 5:
        time.sleep(0.5)
    got = {(i["event_type"], i["outcome"]) for i in incs()}
    assert {("ai_prompt", "blocked"), ("ai_prompt", "allowed_override"), ("browser_upload", "blocked"),
            ("browser_paste", "blocked"), ("browser_form", "blocked")} <= got, got
    j = [i for i in incs() if i["outcome"] == "allowed_override"][0]
    assert "Legal approved" in json.dumps(j["summary"]["attributes"]) and j["summary"]["host"] == "WS-BROWSER"
    users = {i["user"] for i in incs()}
    if WIN:                                       # the real logon user of this PC, the same on every event
        assert len(users) == 1 and next(iter(users)), users
    else:
        assert users == {"erin@acme.example"}
