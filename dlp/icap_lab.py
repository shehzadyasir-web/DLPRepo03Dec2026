"""Local ICAP lab: a mock HTTP proxy that speaks RFC 3507 REQMOD/RESPMOD to dlp/icap.py.

Synthetic hosts only (lab.example, files.example.net). Never connects off-box, never inspects live
traffic, never enables enforcement. Default policy stays monitor-only.

    python -m dlp.cli icap-lab                  # one-shot synthetic PAN/PCI through REQMOD + RESPMOD
    python -m dlp.cli icap-lab --serve          # mock proxy on 127.0.0.1:13128
    docker compose -f docker/icap-lab.yml up --abort-on-container-exit
"""
from __future__ import annotations

import json
import socket
import socketserver
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .icap import IcapServer, read_chunks, read_headers

LAB_HOSTS = frozenset({"lab.example", "files.example.net"})
SYNTHETIC_PAN = "4111 1111 1111 1111"          # Visa test PAN (Luhn-valid); not a real card
PAN_FORM = f"name=alice&card={SYNTHETIC_PAN}&exp=12/28".encode()
PAN_PAGE = (f"<!doctype html><title>lab</title><p>Visa test PAN {SYNTHETIC_PAN}</p>").encode()


def _icap_headers(method: str, port: int, service: str, enc: str, user: str, allow204: bool) -> bytes:
    hdr = [f"{method} icap://127.0.0.1:{port}/{service} ICAP/1.0", f"Host: 127.0.0.1:{port}",
           f"Encapsulated: {enc}", "X-Client-IP: 10.1.2.3"]
    if user:
        import base64
        hdr.append(f"X-Authenticated-User: {base64.b64encode(user.encode()).decode()}")
    if allow204:
        hdr.append("Allow: 204")
    return ("\r\n".join(hdr) + "\r\n\r\n").encode()


def _read_icap_response(f) -> tuple[str, dict[str, str], bytes]:
    status = f.readline().decode().strip()
    headers: dict[str, str] = {}
    while (line := f.readline()) not in (b"\r\n", b""):
        k, _, v = line.decode().partition(":")
        headers[k.lower()] = v.strip()
    payload = b""
    enc = headers.get("encapsulated", "")
    if "res-body" in enc or "req-body" in enc:
        hdr_len = int(enc.split("body=")[1])
        payload = f.read(hdr_len)
        while (size := int(f.readline().split(b";")[0], 16)):
            payload += f.read(size)
            f.readline()
        f.readline()
    elif "null-body=" in enc and enc != "null-body=0":
        payload = f.read(int(enc.split("null-body=")[1]))
    return status, headers, payload


class IcapClient:
    """Minimal RFC 3507 client used by the mock proxy (and tests)."""

    def __init__(self, host: str, port: int, timeout: float = 10):
        self.host, self.port, self.timeout = host, port, timeout

    def transact(self, method: str, service: str, enc: str, http_hdr: bytes, body: bytes | None,
                 user: str = "WinNT://ACME/alice", allow204: bool = True) -> tuple[str, dict[str, str], bytes]:
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            f = s.makefile("rb")
            s.sendall(_icap_headers(method, self.port, service, enc, user, allow204) + http_hdr)
            if body is not None:
                s.sendall(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
            return _read_icap_response(f)
        finally:
            s.close()

    def reqmod(self, req_hdr: bytes, body: bytes | None, **kw) -> tuple[str, dict[str, str], bytes]:
        enc = f"req-hdr=0, req-body={len(req_hdr)}" if body is not None else f"req-hdr=0, null-body={len(req_hdr)}"
        return self.transact("REQMOD", "reqmod", enc, req_hdr, body, **kw)

    def respmod(self, req_hdr: bytes, res_hdr: bytes, body: bytes | None, **kw) -> tuple[str, dict[str, str], bytes]:
        if body is not None:
            enc = f"req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}"
        else:
            enc = f"req-hdr=0, res-hdr={len(req_hdr)}, null-body={len(req_hdr) + len(res_hdr)}"
        return self.transact("RESPMOD", "respmod", enc, req_hdr + res_hdr, body, **kw)

    def options(self, service: str = "reqmod") -> str:
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            s.sendall(f"OPTIONS icap://127.0.0.1/{service} ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
            return s.recv(4096).decode()
        finally:
            s.close()


def http_request(method: str, path: str, host: str, body: bytes | None = None,
                 content_type: str | None = None) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def http_response(status: str, body: bytes, content_type: str = "text/html") -> tuple[bytes, bytes]:
    hdr = (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    return hdr, body


def _http_msg(method: str, target: str, host: str, headers: dict[str, str], body: bytes) -> bytes:
    skip = {"proxy-connection", "connection", "keep-alive", "transfer-encoding", "te", "trailer",
            "upgrade", "host", "content-length"}
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}"]
    for k, v in headers.items():
        if k.lower() not in skip:
            lines.append(f"{k}: {v}")
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _read_http_body(rfile, headers: dict[str, str]) -> bytes:
    if "content-length" in headers:
        return rfile.read(int(headers["content-length"]))
    if headers.get("transfer-encoding", "").lower() == "chunked":
        data, _, _ = read_chunks(rfile, 10 * 1024 * 1024)
        return data
    return b""


class LabOriginHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            first, headers = read_headers(self.rfile)
        except (ConnectionError, OSError):
            return
        parts = first.split(" ")
        method, path = (parts[0], parts[1].split("?")[0]) if len(parts) >= 2 else ("GET", "/")
        _read_http_body(self.rfile, headers)
        if method == "GET" and path.startswith("/pan"):
            page, ctype = PAN_PAGE, "text/html"
        elif method == "POST" and path.startswith("/upload"):
            page, ctype = b"ok", "text/plain"
        elif method == "GET":
            page, ctype = b"clean", "text/plain"
        else:
            self._send(404, b"no", "text/plain")
            return
        self._send(200, page, ctype)

    def _send(self, code: int, body: bytes, content_type: str):
        reason = {200: "OK", 404: "Not Found"}.get(code, "OK")
        hdr = (f"HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        self.wfile.write(hdr + body)
        self.wfile.flush()


class LabOrigin(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class MockHttpProxyHandler(socketserver.StreamRequestHandler):
    server: "MockHttpProxy"

    def handle(self):
        try:
            first, headers = read_headers(self.rfile)
        except (ConnectionError, OSError):
            return
        parts = first.split(" ")
        if len(parts) < 2:
            return self._raw(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            return self._raw(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        host, path = self._host_path(target, headers.get("host", ""))
        if host not in LAB_HOSTS:
            msg = b"this mock proxy only serves synthetic lab hosts; it does not inspect live traffic"
            return self._raw(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                             + f"Content-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode() + msg)
        body = _read_http_body(self.rfile, headers)
        lab = self.server.lab
        icap = IcapClient(lab.host, lab.icap_port)
        req_hdr = http_request(method, path, host, body if body else None,
                               headers.get("content-type"))
        st, _, payload = icap.reqmod(req_hdr, body if body else None)
        if st.startswith("ICAP/1.0 200") and payload.startswith(b"HTTP/1.1 403"):
            return self._raw(payload)                        # enforce path (lab itself never turns this on)
        res_status, res_hdrs, res_body = self._origin(method, path, headers, body)
        res_hdr = (f"HTTP/1.1 {res_status}\r\n" +
                   "".join(f"{k}: {v}\r\n" for k, v in res_hdrs.items()) + "\r\n").encode()
        st, _, payload = icap.respmod(req_hdr, res_hdr, res_body)
        if st.startswith("ICAP/1.0 200") and payload.startswith(b"HTTP/1.1 403"):
            return self._raw(payload)
        out = res_hdr + res_body
        self._raw(out)

    def _host_path(self, target: str, host_hdr: str) -> tuple[str, str]:
        if target.startswith("http://") or target.startswith("https://"):
            u = urlsplit(target)
            if u.scheme != "http":
                return ("", "/")
            return ((u.hostname or "").lower(), (u.path or "/") + (f"?{u.query}" if u.query else ""))
        host = (host_hdr.split(":")[0] if host_hdr else "").lower()
        return host, target

    def _origin(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[str, dict, bytes]:
        lab = self.server.lab
        raw = _http_msg(method, path, f"{lab.host}:{lab.origin_port}", headers, body or b"")
        s = socket.create_connection((lab.host, lab.origin_port), timeout=10)
        try:
            s.sendall(raw)
            f = s.makefile("rb")
            first, hdrs = read_headers(f)
            resp_body = _read_http_body(f, hdrs)
            status = " ".join(first.split(" ")[1:]) if first.split(" ")[1:] else "200 OK"
            return status, hdrs, resp_body
        finally:
            s.close()

    def _raw(self, data: bytes):
        self.wfile.write(data)
        self.wfile.flush()


class MockHttpProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, lab: "IcapLab"):
        super().__init__(addr, MockHttpProxyHandler)
        self.lab = lab


class IcapLab:
    """Loopback ICAP server + mock HTTP proxy + canned origin. Monitor-only."""

    def __init__(self, svc, host: str = "127.0.0.1", icap_port: int = 0, proxy_port: int = 0,
                 origin_port: int = 0):
        self.svc, self.host = svc, host
        self.icap_port, self.proxy_port, self.origin_port = icap_port, proxy_port, origin_port
        self.icap: IcapServer | None = None
        self.proxy: MockHttpProxy | None = None
        self.origin: LabOrigin | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> "IcapLab":
        self.origin = LabOrigin((self.host, self.origin_port), LabOriginHandler)
        self.icap = IcapServer((self.host, self.icap_port), self.svc, enforce=False)
        self.origin_port = self.origin.server_address[1]
        self.icap_port = self.icap.server_address[1]
        self.proxy = MockHttpProxy((self.host, self.proxy_port), self)
        self.proxy_port = self.proxy.server_address[1]
        for srv in (self.origin, self.icap, self.proxy):
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def stop(self) -> None:
        for srv in (self.proxy, self.icap, self.origin):
            if srv is not None:
                srv.shutdown()
                srv.server_close()

    def demo(self) -> dict:
        """Send synthetic PAN/PCI through REQMOD (upload) and RESPMOD (download)."""
        proxy = f"http://{self.host}:{self.proxy_port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))

        def call(url: str, data: bytes | None = None) -> tuple[int, bytes]:
            req = urllib.request.Request(url, data=data)
            try:
                with opener.open(req, timeout=10) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()

        up_status, up_body = call("http://lab.example/upload", PAN_FORM)
        down_status, down_body = call("http://lab.example/pan")
        clean_status, clean_body = call("http://lab.example/")
        stats = dict(self.icap.stats) if self.icap else {}
        ok = (up_status == 200 and down_status == 200 and clean_status == 200
              and stats.get("incidents", 0) >= 2 and stats.get("blocked", 0) == 0)
        return {
            "ok": ok,
            "monitor_only": True,
            "enforce": False,
            "synthetic_only": True,
            "live_traffic": False,
            "proxy": proxy,
            "icap": f"icap://{self.host}:{self.icap_port}/reqmod",
            "origin": f"http://{self.host}:{self.origin_port}",
            "upload_pan": {"http": up_status, "body": up_body.decode("utf-8", "replace")[:80]},
            "download_pan": {"http": down_status, "contains_pan": SYNTHETIC_PAN.encode() in down_body},
            "clean_get": {"http": clean_status, "body": clean_body.decode("utf-8", "replace")[:40]},
            "stats": stats,
        }


def run_lab(svc, host: str = "127.0.0.1", icap_port: int = 0, proxy_port: int = 0,
            origin_port: int = 0, serve: bool = False) -> int:
    if serve:
        icap_port = icap_port or 1344
        proxy_port = proxy_port or 13128
        origin_port = origin_port or 18080
    lab = IcapLab(svc, host, icap_port, proxy_port, origin_port).start()
    try:
        if serve:
            print(f"ICAP lab (monitor only, synthetic hosts) mock proxy http://{host}:{lab.proxy_port}")
            print(f"  ICAP  icap://{host}:{lab.icap_port}/reqmod and /respmod")
            print(f"  origin http://{host}:{lab.origin_port}  (loopback; not published)")
            print("  curl -x {0}:{1} http://lab.example/pan".format(host, lab.proxy_port))
            print("  curl -x {0}:{1} -d 'card=4111 1111 1111 1111' http://lab.example/upload".format(
                host, lab.proxy_port))
            print("Default policy stays monitor-only. Ctrl-C to stop.")
            threading.Event().wait()
            return 0
        report = lab.demo()
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1
    except KeyboardInterrupt:
        print("\nstopped")
        return 0
    finally:
        lab.stop()
