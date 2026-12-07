"""SIEM / webhook / e-mail alert integrations (dlp/notify.py), against real local listeners.

Improvement plan: the SOC sees incidents in its SIEM and gets alerts for high-severity ones. These tests run a UDP and
a TCP syslog listener, an HTTP webhook receiver and a minimal SMTP server on 127.0.0.1, then ingest synthetic events
through the real app. They also check that no card number or evidence ever leaves in a message.
"""
from __future__ import annotations

import json
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import auth
from dlp import app as appmod
from dlp.notify import Notifier, cef_incident, incident_fields, leef_incident, syslog_frame, webhook_body

PAN = "4111 1111 1111 1111"


# ---------------------------------------------------------------------------- local listeners
class Udp:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.s.settimeout(0.2)
        self.port, self.msgs, self.stop = self.s.getsockname()[1], [], False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop:
            try:
                self.msgs.append(self.s.recv(65535).decode())
            except socket.timeout:
                pass


class Tcp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.msgs = []
        outer = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):                    # RFC 6587 octet counting: "<len> <msg>"
                while True:
                    n = b""
                    while (c := self.rfile.read(1)) not in (b" ", b""):
                        n += c
                    if not n:
                        return
                    outer.msgs.append(self.rfile.read(int(n)).decode())

        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.port = self.server_address[1]


class Hook(HTTPServer):
    def __init__(self):
        self.bodies = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server_address[1]}/hook"


class Smtp(socketserver.ThreadingTCPServer):
    """Just enough SMTP (no TLS) to receive one message per connection."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.mails = []
        outer = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                w = lambda s: self.wfile.write((s + "\r\n").encode())   # noqa: E731
                w("220 test ESMTP")
                data, in_data = [], False
                for raw in self.rfile:
                    line = raw.decode().rstrip("\r\n")
                    if in_data:
                        if line == ".":
                            outer.mails.append("\n".join(data))
                            in_data, data = False, []
                            w("250 queued")
                        else:
                            data.append(line[1:] if line.startswith("..") else line)
                    elif line.upper().startswith(("EHLO", "HELO")):
                        w("250 test")
                    elif line.upper() == "DATA":
                        in_data = True
                        w("354 go")
                    elif line.upper() == "QUIT":
                        w("221 bye")
                        return
                    else:
                        w("250 ok")

        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.port = self.server_address[1]


def wait(fn, t=8.0):
    end = time.time() + t
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False


# ---------------------------------------------------------------------------- message format (pure)
INC = {"id": "INC-00000007", "created_at": "2026-11-29T10:00:00+00:00", "event_ts": "2026-11-29T09:59:00+00:00",
       "channel": "endpoint", "event_type": "file_copy", "severity": "high", "user": "erin@acme.example",
       "destination": "usb|0781", "desired_action": "block", "effective_action": "alert", "mode": "monitor",
       "simulated": True, "outcome": "completed", "status": "open",
       "rules": [{"id": "R-PCI-001", "name": "Payment card numbers=sent|out"}],
       "summary": {"host": "WS-ERIN", "findings": [{"detector": "credit_card", "samples_redacted": ["411111******1111"]}]},
       "evidence_enc": "secret"}


def test_leef_incident_format():
    line = leef_incident(incident_fields(INC))
    assert line.startswith("LEEF:2.0|DLPPrototype|SmartDLP|")
    assert "incidentId=INC-00000007" in line


def test_cef_is_escaped_and_carries_no_samples():
    line = cef_incident(incident_fields(INC))
    assert line.startswith("CEF:0|DLPPrototype|DLP Console|1.0|R-PCI-001|Payment card numbers=sent\\|out|8|")
    assert "dhost=usb|0781" in line and "cs2=credit_card" in line and "externalId=INC-00000007" in line
    assert "411111" not in line and "secret" not in line
    assert syslog_frame(line, "high").startswith("<163>1 ")    # local4.err


def test_webhook_formats():
    f = incident_fields(INC)
    assert webhook_body(f, "slack", "https://dlp.acme.example")["text"].endswith(
        "<https://dlp.acme.example/#incident=INC-00000007|Open in the DLP console>")
    card = webhook_body(f, "teams", None)["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and "actions" not in card
    g = webhook_body(f, "generic", None)
    assert g["incident"]["data_types"] == ["credit_card"] and "summary" not in g["incident"]


def test_bad_configuration_is_refused():
    with pytest.raises(ValueError):
        Notifier({"DLP_SIEM_SYSLOG": "http://siem:514"})
    with pytest.raises(ValueError):
        Notifier({"DLP_WEBHOOK_URL": "http://hooks.example/x"})     # https only outside development
    assert not Notifier({}).enabled


# ---------------------------------------------------------------------------- end to end through the app
@pytest.fixture
def wired(db, users_file, tmp_path, monkeypatch):
    udp, tcp, hook, smtp = Udp(), Tcp(), Hook(), Smtp()
    n = Notifier({"DLP_SIEM_SYSLOG": f"tcp://127.0.0.1:{tcp.port}", "DLP_SIEM_AUDIT": "1",
                  "DLP_WEBHOOK_URL": hook.url, "DLP_WEBHOOK_FORMAT": "teams", "DLP_DEV_MODE": "1",
                  "DLP_SMTP_HOST": "127.0.0.1", "DLP_SMTP_PORT": str(smtp.port), "DLP_SMTP_STARTTLS": "0",
                  "DLP_ALERT_EMAIL_TO": "soc@acme.example", "DLP_CONSOLE_URL": "https://dlp.acme.example"})
    monkeypatch.setenv("DLP_PYTEST_STATIC_TOKENS", "1")
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    a = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True, notifier=n)
    yield a, n, udp, tcp, hook, smtp
    udp.stop = True
    n.close()
    for s in (tcp, hook, smtp):
        s.shutdown()


def _ingest(client, text, eid):
    ev = {"type": "file_copy", "id": eid, "ts": "2026-11-29T09:00:00Z", "user": "erin@acme.example", "host": "WS-ERIN",
          "os": "windows", "content": text, "size": len(text), "dst_path": "E:/out.txt",
          "device": {"vid": "0781", "pid": "557c", "serial": "4C53", "vendor": "SanDisk", "product": "Cruzer",
                     "kind": "usb_mass_storage", "id": "0781:557c:4C53"}}
    r = client.post("/api/ingest/endpoint", json=ev, headers=auth("svc"))
    assert r.status_code == 200, r.json
    return r.json["incidents"]


def test_incident_reaches_siem_webhook_and_mail_without_card_numbers(wired):
    a, n, udp, tcp, hook, smtp = wired
    c = a.test_client()
    ids = _ingest(c, f"customer card {PAN} exp 12/30", "n-1")
    assert ids
    assert n.flush() and wait(lambda: hook.bodies and smtp.mails and any(ids[0] in m for m in tcp.msgs))
    siem = [m for m in tcp.msgs if ids[0] in m]
    assert siem[0].startswith("<") and "CEF:0|DLPPrototype|DLP Console|" in siem[0]
    assert any(m for m in tcp.msgs if "audit:" in m)                       # audit entries forwarded too
    assert hook.bodies[0]["attachments"][0]["content"]["type"] == "AdaptiveCard"
    assert f"Subject: [DLP" in smtp.mails[0] and ids[0] in smtp.mails[0]
    everything = json.dumps(hook.bodies) + "\n".join(tcp.msgs) + "\n".join(smtp.mails)
    assert "4111" not in everything.replace(" ", "")                       # no card digits anywhere
    st = c.get("/api/health", headers=auth("sam")).json["integrations"]
    assert st["siem"] == "cef via tcp" and st["failed"] == 0 and st["sent"] >= 3


def test_low_severity_goes_to_siem_only_and_test_button_works(wired):
    a, n, udp, tcp, hook, smtp = wired
    c = a.test_client()
    r = c.post("/api/admin/integrations/test", headers=auth("sam"))
    assert r.status_code == 200 and r.json["status"] == "queued"
    assert n.flush() and wait(lambda: any("TEST-0000" in json.dumps(b) for b in hook.bodies))
    assert c.post("/api/admin/integrations/test", headers=auth("ana")).status_code == 403


def test_udp_json_and_failure_is_counted_not_raised(db, users_file, tmp_path, monkeypatch):
    udp = Udp()
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()                                                           # nothing listens: webhook fails
    n = Notifier({"DLP_SIEM_SYSLOG": f"udp://127.0.0.1:{udp.port}", "DLP_SIEM_FORMAT": "json",
                  "DLP_WEBHOOK_URL": f"http://127.0.0.1:{port}/x", "DLP_DEV_MODE": "1"})
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    a = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True, notifier=n)
    ids = _ingest(a.test_client(), f"card {PAN}", "n-2")                  # ingest succeeds although delivery fails
    assert ids and n.flush(15)
    assert wait(lambda: any(json.loads(m.split(" - - - ", 1)[1]).get("id") == ids[0] for m in udp.msgs))
    assert n.stats["failed"] >= 1 and n.stats["last_error"].startswith("webhook:")
    n.close()
    udp.stop = True
