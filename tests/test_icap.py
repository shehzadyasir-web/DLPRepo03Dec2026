"""dlp/icap.py: ICAP REQMOD/RESPMOD, plus the local mock-proxy lab (synthetic PAN/PCI only)."""
from __future__ import annotations

import base64
import http.client
import json
import socket
import threading
from pathlib import Path
from urllib.parse import urlencode

import pytest
import yaml

from dlp.icap import IcapServer, read_headers, user_from
from dlp.icap_lab import IcapClient, IcapLab, LAB_HOSTS, PAN_PAGE, SYNTHETIC_PAN, http_request, http_response
from dlp.models import Channel

CARD = b"name=alice&card=4111 1111 1111 1111&exp=12/28"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def icap(svc):
    servers = []

    def start(enforce=False, max_body=1024 * 1024, svc_override=None):
        s = IcapServer(("127.0.0.1", 0), svc_override or svc, enforce, max_body)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        return s
    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def reqmod(port, body: bytes | None, preview: int | None = None, allow204=True, user="WinNT://ACME/alice",
           conn=None):
    http = (b"POST /upload HTTP/1.1\r\nHost: files.example.net\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            + (f"Content-Length: {len(body)}\r\n".encode() if body is not None else b"") + b"\r\n")
    enc = f"req-hdr=0, req-body={len(http)}" if body is not None else f"req-hdr=0, null-body={len(http)}"
    hdr = [f"REQMOD icap://127.0.0.1:{port}/reqmod ICAP/1.0", f"Host: 127.0.0.1:{port}", f"Encapsulated: {enc}",
           "X-Client-IP: 10.1.2.3", f"X-Authenticated-User: {base64.b64encode(user.encode()).decode()}"]
    if allow204:
        hdr.append("Allow: 204")
    if preview is not None:
        hdr.append(f"Preview: {preview}")
    s = conn or socket.create_connection(("127.0.0.1", port), timeout=10)
    f = s.makefile("rb")
    msg = ("\r\n".join(hdr) + "\r\n\r\n").encode() + http
    if body is None:
        s.sendall(msg)
    elif preview is not None and preview < len(body):
        s.sendall(msg + f"{preview:x}\r\n".encode() + body[:preview] + b"\r\n0\r\n\r\n")
        assert f.readline().startswith(b"ICAP/1.0 100")
        f.readline()
        rest = body[preview:]
        s.sendall(f"{len(rest):x}\r\n".encode() + rest + b"\r\n0\r\n\r\n")
    else:
        end = b"0; ieof\r\n\r\n" if preview is not None else b"0\r\n\r\n"
        s.sendall(msg + f"{len(body):x}\r\n".encode() + body + b"\r\n" + end)
    status = f.readline().decode().strip()
    headers = {}
    while (line := f.readline()) not in (b"\r\n", b""):
        k, _, v = line.decode().partition(":")
        headers[k.lower()] = v.strip()
    payload = b""
    if "res-body" in headers.get("encapsulated", "") or "req-body" in headers.get("encapsulated", ""):
        hdr_len = int(headers["encapsulated"].split("body=")[1])
        payload = f.read(hdr_len)
        while (size := int(f.readline().split(b";")[0], 16)):
            payload += f.read(size)
            f.readline()
        f.readline()
    elif "null-body=" in headers.get("encapsulated", "") and headers["encapsulated"] != "null-body=0":
        payload = f.read(int(headers["encapsulated"].split("null-body=")[1]))
    return status, headers, payload, s


def test_options_advertises_reqmod_respmod_and_preview(icap):
    s = icap()
    c = socket.create_connection(("127.0.0.1", s.server_address[1]), timeout=10)
    c.sendall(f"OPTIONS icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
    data = c.recv(4096).decode()
    assert data.startswith("ICAP/1.0 200") and "REQMOD" in data and "RESPMOD" in data and "Allow: 204" in data
    c2 = socket.create_connection(("127.0.0.1", s.server_address[1]), timeout=10)
    c2.sendall(f"OPTIONS icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
    data2 = c2.recv(4096).decode()
    assert data2.startswith("ICAP/1.0 200") and "RESPMOD" in data2


def test_monitor_mode_records_incident_and_lets_the_upload_through(icap, store):
    s = icap()
    status, _, _, _ = reqmod(s.server_address[1], CARD)
    assert status.startswith("ICAP/1.0 204")
    assert s.stats["incidents"] == 1 and s.stats["blocked"] == 0
    inc = store.list_incidents(None, None, None, None, None, None, None, 10)["items"][0]
    assert inc["channel"] == "network" and inc["user"] == "alice"


def test_clean_upload_preview_and_keepalive(icap):
    s = icap()
    port = s.server_address[1]
    status, _, _, c = reqmod(port, b"hello world, nothing to see" * 50, preview=16)
    assert status.startswith("ICAP/1.0 204")
    status, _, _, _ = reqmod(port, b"short", preview=4096, conn=c)          # same connection, ieof in preview
    assert status.startswith("ICAP/1.0 204")
    status, _, _, _ = reqmod(port, None, conn=c)                            # GET-like, no body
    assert status.startswith("ICAP/1.0 204") and s.stats["incidents"] == 0


def test_without_allow_204_the_request_is_echoed_unchanged(icap):
    s = icap()
    status, h, payload, _ = reqmod(s.server_address[1], b"plain text body", allow204=False)
    assert status.startswith("ICAP/1.0 200") and "req-body" in h["encapsulated"]
    assert payload.endswith(b"plain text body") and b"POST /upload" in payload


def test_enforce_returns_a_block_page_only_for_enforce_mode_blocks(icap, svc):
    class Fake:
        def __init__(self, mode):
            self.mode = mode

        def ingest(self, ch, raw, p):
            return {"incidents": ["INC-1"], "decisions": [{"incident": "INC-1", "effective_action": "block",
                                                           "mode": self.mode}]}
    s = icap(enforce=True, svc_override=Fake("enforce"))
    status, _, payload, _ = reqmod(s.server_address[1], CARD)
    assert status.startswith("ICAP/1.0 200") and payload.startswith(b"HTTP/1.1 403") and b"INC-1" in payload
    s2 = icap(enforce=True, svc_override=Fake("monitor"))
    assert reqmod(s2.server_address[1], CARD)[0].startswith("ICAP/1.0 204")
    s3 = icap(enforce=False, svc_override=Fake("enforce"))                   # DLP_ICAP_ENFORCE not set
    assert reqmod(s3.server_address[1], CARD)[0].startswith("ICAP/1.0 204")


def test_monitor_preview_2mb_pan_returns_ok_not_500(icap, store):
    body = b"x" * (2 * 1024 * 1024) + CARD
    s = icap(max_body=10 * 1024 * 1024)
    status, _, _, _ = reqmod(s.server_address[1], body, preview=4096)
    assert status.startswith(("ICAP/1.0 200", "ICAP/1.0 204"))


def test_body_over_the_limit_is_passed_and_counted_uninspected(icap):
    s = icap(max_body=64)
    status, _, _, _ = reqmod(s.server_address[1], b"x" * 200 + CARD)
    assert status.startswith("ICAP/1.0 204") and s.stats["uninspected"] == 1


def test_declared_chunk_size_is_not_read_in_one_allocation():
    """A chunk size is attacker-controlled. read() must not be asked for the whole declared size."""
    import io
    from dlp.icap import read_chunks

    class Spy(io.BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.max_n = 0

        def read(self, n=-1):
            if isinstance(n, int) and n > 0:
                self.max_n = max(self.max_n, n)
            return super().read(n)

    payload = b"B" * 200_000
    spy = Spy(f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n")
    data, ieof, truncated = read_chunks(spy, 64)
    assert truncated and data == b"" and not ieof
    assert spy.max_n <= 64 * 1024
    huge = Spy(b"10000000\r\nhi")          # declares 256 MiB, then two bytes
    with pytest.raises(ConnectionError):
        read_chunks(huge, 64)
    assert huge.max_n <= 64 * 1024


def test_user_parsing():
    assert user_from({"x-authenticated-user": base64.b64encode(b"WinNT://ACME/bob").decode()}) == "bob"
    assert user_from({"x-authenticated-user": "LDAP://dc/cn=x/carol"}) == "carol"
    assert user_from({}) is None


def _respmod(port, body: bytes, allow204=True, user="WinNT://ACME/alice"):
    req_hdr = http_request("GET", "/pan", "files.example.net")
    res_hdr, _ = http_response("200 OK", body)
    client = IcapClient("127.0.0.1", port)
    return client.respmod(req_hdr, res_hdr, body, user=user, allow204=allow204)


def test_respmod_monitor_records_incident_and_lets_the_download_through(icap, store):
    s = icap()
    status, _, payload = _respmod(s.server_address[1], PAN_PAGE)
    assert status.startswith("ICAP/1.0 204")
    assert s.stats["incidents"] == 1 and s.stats["blocked"] == 0
    inc = store.list_incidents(None, None, None, None, None, None, None, 10)["items"][0]
    assert inc["channel"] == "network" and inc["user"] == "alice"


def test_respmod_without_allow_204_echoes_the_response(icap):
    s = icap()
    status, h, payload = _respmod(s.server_address[1], b"plain download", allow204=False)
    assert status.startswith("ICAP/1.0 200") and "res-body" in h["encapsulated"]
    assert payload.endswith(b"plain download") and b"HTTP/1.1 200" in payload


def test_respmod_enforce_returns_a_block_page_only_for_enforce_mode_blocks(icap):
    class Fake:
        def __init__(self, mode):
            self.mode = mode

        def ingest(self, ch, raw, p):
            return {"incidents": ["INC-2"], "decisions": [{"incident": "INC-2", "effective_action": "block",
                                                           "mode": self.mode}]}
    s = icap(enforce=True, svc_override=Fake("enforce"))
    status, _, payload = _respmod(s.server_address[1], PAN_PAGE)
    assert status.startswith("ICAP/1.0 200") and payload.startswith(b"HTTP/1.1 403") and b"INC-2" in payload
    s2 = icap(enforce=True, svc_override=Fake("monitor"))
    assert _respmod(s2.server_address[1], PAN_PAGE)[0].startswith("ICAP/1.0 204")
    s3 = icap(enforce=False, svc_override=Fake("enforce"))
    assert _respmod(s3.server_address[1], PAN_PAGE)[0].startswith("ICAP/1.0 204")


def test_lab_mock_proxy_sends_synthetic_pan_pci_reqmod_and_respmod(svc, store):
    lab = IcapLab(svc).start()
    try:
        report = lab.demo()
        assert report["ok"] and report["monitor_only"] and not report["enforce"]
        assert report["live_traffic"] is False and report["synthetic_only"] is True
        assert report["upload_pan"]["http"] == 200 and report["download_pan"]["http"] == 200
        assert report["download_pan"]["contains_pan"]
        assert report["clean_get"]["http"] == 200
        assert report["stats"]["incidents"] >= 2 and report["stats"]["blocked"] == 0
        items = store.list_incidents(None, None, None, None, None, None, None, 20)["items"]
        assert all(i["channel"] == "network" for i in items)
        assert any(i["user"] == "alice" for i in items)
        assert SYNTHETIC_PAN.split()[0] == "4111"
        assert "lab.example" in LAB_HOSTS
    finally:
        lab.stop()


def test_lab_mock_proxy_refuses_non_lab_hosts(svc):
    lab = IcapLab(svc).start()
    try:
        import urllib.error
        import urllib.request
        proxy = f"http://127.0.0.1:{lab.proxy_port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
        req = urllib.request.Request("http://example.com/")
        with pytest.raises(urllib.error.HTTPError) as ei:
            opener.open(req, timeout=10)
        assert ei.value.code == 403
        assert lab.icap.stats["requests"] == 0
    finally:
        lab.stop()


def test_form_post_inspects_browser_encoding_before_forwarding(svc, P, monkeypatch):
    from dlp.icap_lab import LabOriginHandler

    received = []

    def receive(handler):
        _, headers = read_headers(handler.rfile)
        received.append(handler.rfile.read(int(headers["content-length"])))
        handler._send(200, b"received", "text/plain")

    monkeypatch.setattr(LabOriginHandler, "handle", receive)
    lab = IcapLab(svc).start()
    form_type = "application/x-www-form-urlencoded; charset=UTF-8"
    card = urlencode({"card": SYNTHETIC_PAN}).encode()
    clean = urlencode({"note": "C++ team lunch"}).encode()

    def post(body, content_type=form_type):
        conn = http.client.HTTPConnection(lab.host, lab.proxy_port, timeout=10)
        try:
            conn.request("POST", "http://lab.example/upload", body, {"Content-Type": content_type})
            response = conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()

    try:
        lab.icap.enforce = True
        # The default monitor policy still forwards the exact encoded request.
        assert post(card) == 200 and received == [card]
        version = svc.propose_channel_mode(Channel.NETWORK, "enforce", P("paul"), "Test form inspection")
        assert svc.test_version(version, P("paul"))["passed"]
        svc.approve(version, P("priya"))
        received.clear()
        statuses = [post(card), post(card.replace(b"+", b"%20")), post(clean), post(card, "text/plain")]
        assert (statuses, received) == ([403, 403, 200, 200], [clean, card])
        incidents = svc.store.list_incidents()["items"]
        assert sorted(i["mode"] for i in incidents) == ["enforce", "enforce", "monitor"]
        for item in incidents:
            detail = svc.store.get(item["id"])
            assert any(rule["id"] == "R-PCI-001" for rule in detail["rules"])
            assert detail["policy_version"] == (version if detail["mode"] == "enforce" else 1)
            assert any(f["data_class"] == "pan" and f["count"] == 1 for f in detail["summary"]["findings"])
            visible = json.dumps(detail)
            assert all(value not in visible for value in
                       (SYNTHETIC_PAN, SYNTHETIC_PAN.replace(" ", ""), card.decode(), card.decode().replace("+", "%20")))
    finally:
        lab.stop()


def test_icap_lab_compose_stays_isolated_and_monitor_only():
    doc = yaml.safe_load((ROOT / "docker" / "icap-lab.yml").read_text())
    svc = doc["services"]["icap-lab"]
    env = svc.get("environment") or {}
    assert svc.get("network_mode") == "none"
    assert env.get("DLP_ICAP_ENFORCE") in (None, "0")
    assert "DLP_ICAP_ENFORCE" not in (svc.get("command") or [])
    assert svc["command"] == ["icap-lab"]
    text = (ROOT / "docker" / "icap-lab.yml").read_text()
    assert "DLP_ICAP_ENFORCE" in text and "Do not set DLP_ICAP_ENFORCE" in text
