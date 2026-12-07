"""ICAP server (RFC 3507) for the network channel: a web proxy / SWG sends HTTP messages to the DLP
server with REQMOD (uploads) or RESPMOD (downloads), the body is inspected by the normal policy engine,
and the answer tells the proxy to let it through or to answer the user with a block page.

    python -m dlp.cli icap-server [--host 127.0.0.1] [--port 1344]        # monitor only (default)
    python -m dlp.cli icap-lab                                            # mock proxy + synthetic PAN/PCI
    python -m dlp.cli icap-lab --serve                                    # mock HTTP proxy on :13128
    docker compose -f docker/icap-lab.yml up --abort-on-container-exit
    DLP_ICAP_ENFORCE=1 python -m dlp.cli icap-server ...                    # block when the policy says block

The lab mock proxy only serves synthetic hosts (lab.example). It does not connect off-box or inspect live
traffic. Default policy stays monitor-only. Do not set DLP_ICAP_ENFORCE without owner approval.

Proxy side (Squid example; not run here — the lab uses a mock proxy):
    icap_enable on
    icap_service dlp_req reqmod_precache bypass=on icap://dlp-icap.example:1344/reqmod
    icap_service dlp_res respmod_precache bypass=on icap://dlp-icap.example:1344/respmod
    adaptation_access dlp_req allow all
    adaptation_access dlp_res allow all
    icap_send_client_ip on
    icap_send_client_username on          # sends X-Authenticated-User
    icap_client_username_encode on

STATUS: Verified (lab) against a local mock proxy (tests/test_icap.py, python -m dlp.cli icap-lab),
including preview, chunked bodies, REQMOD and RESPMOD. NOT tested with a real proxy (Squid, Zscaler,
Netskope, Blue Coat / Symantec, F5). Monitor mode is the default: the proxy always gets
"204 no modification" and incidents are recorded; enforcement needs DLP_ICAP_ENFORCE=1 *and* a policy
rule in enforce mode - turn it on only with the owner's approval.

Limits: REQMOD (uploads, form posts, API calls) and RESPMOD (response bodies). Bodies over
DLP_ICAP_MAX_BODY (default 10 MB) are passed without inspection and recorded as uninspectable.
Proxies that do not decrypt TLS send nothing for HTTPS.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import socketserver
import threading
import uuid
from urllib.parse import unquote_to_bytes

from .models import Channel
from .rbac import Principal

log = logging.getLogger("dlp.icap")
ISTAG = '"dlp-icap-2"'
MAX_HEADER = 64 * 1024
_HDR_PARTS = ("req-hdr", "res-hdr")
_BODY_PARTS = ("req-body", "res-body", "opt-body")


class IcapError(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code, self.text = code, text


def read_line(f) -> bytes:
    line = f.readline(MAX_HEADER + 1)
    if not line:
        raise ConnectionError("closed")
    if len(line) > MAX_HEADER:
        raise IcapError(400, "Bad Request")
    return line


def read_headers(f) -> tuple[str, dict[str, str]]:
    first = read_line(f).decode("latin-1").strip()
    h: dict[str, str] = {}
    total = 0
    while True:
        line = read_line(f)
        total += len(line)
        if total > MAX_HEADER:
            raise IcapError(400, "Bad Request")
        if line in (b"\r\n", b"\n"):
            return first, h
        k, _, v = line.decode("latin-1").partition(":")
        h[k.strip().lower()] = v.strip()


_CHUNK_WINDOW = 64 * 1024


def read_chunks(f, limit: int) -> tuple[bytes, bool, bool]:
    """Read ICAP chunked data up to the zero chunk. Returns (data, ieof, truncated).

    The chunk size is attacker-controlled. Reading it in one `read(size)` allocates that many bytes
    before the body limit is applied, so a declared 256 MB chunk is a memory spike even when the
    inspection cap is a few megabytes. Windows here stay small; only up to `limit` is kept.
    """
    out, truncated = bytearray(), False
    while True:
        size_line = read_line(f).decode("latin-1").strip()
        size_s, _, ext = size_line.partition(";")
        try:
            size = int(size_s, 16)
        except ValueError:
            raise IcapError(400, "Bad Request") from None
        if size == 0:
            read_line(f)                                     # CRLF after the last chunk
            return bytes(out), "ieof" in ext.lower(), truncated
        got, buf, overflow = 0, bytearray(), False
        while got < size:
            n = min(size - got, _CHUNK_WINDOW)
            chunk = f.read(n)
            if len(chunk) < n:
                raise ConnectionError("short chunk")
            got += len(chunk)
            if overflow:
                continue
            if len(out) + len(buf) + len(chunk) > limit:
                overflow, buf = True, bytearray()            # this chunk does not fit; do not keep a prefix of it
            else:
                buf += chunk
        f.read(2)                                            # CRLF after the chunk
        if overflow:
            truncated = True
        else:
            out += buf


def parse_encapsulated(v: str) -> dict[str, int]:
    out = {}
    for part in v.split(","):
        k, _, n = part.strip().partition("=")
        if k:
            out[k.strip()] = int(n)
    return out


def read_encapsulated(f, enc: dict[str, int], limit: int) -> tuple[dict[str, bytes], bytes, bool, bool, str | None]:
    """Read encapsulated HTTP parts. Returns (hdr_parts, body, ieof, truncated, body_key)."""
    ordered = sorted(enc.items(), key=lambda kv: kv[1])
    parts: dict[str, bytes] = {}
    body, ieof, truncated, body_key = b"", False, False, None
    for i, (key, off) in enumerate(ordered):
        nxt = ordered[i + 1][1] if i + 1 < len(ordered) else None
        if key in _HDR_PARTS:
            n = (nxt - off) if nxt is not None else 0
            parts[key] = f.read(n) if n > 0 else b""
        elif key in _BODY_PARTS:
            body, ieof, truncated = read_chunks(f, limit)
            body_key = key
    return parts, body, ieof, truncated, body_key


def user_from(h: dict[str, str]) -> str | None:
    u = h.get("x-authenticated-user")
    if not u:
        return None
    try:
        u = base64.b64decode(u, validate=True).decode()
    except ValueError:
        pass
    return u.rstrip("/").split("/")[-1].split("\\")[-1] or None       # WinNT://ACME/alice, LDAP://.../alice


def block_page(incident: str | None) -> bytes:
    ref = f" Reference: {incident}." if incident else ""
    return ("<!doctype html><title>Blocked by data protection policy</title>"
            "<h1>Upload blocked</h1><p>This upload contains data that company policy does not allow to leave the "
            f"organization.{ref} Contact the IT service desk if this is part of your job.</p>").encode()


class IcapHandler(socketserver.StreamRequestHandler):
    server: "IcapServer"

    def handle(self):
        try:
            while True:                                      # persistent connections
                if not self.one():
                    return
        except (ConnectionError, OSError):
            return
        except IcapError as e:
            self.send(f"ICAP/1.0 {e.code} {e.text}", {"Encapsulated": "null-body=0"})
        except Exception:  # noqa: BLE001
            log.exception("icap request failed")
            self.send("ICAP/1.0 500 Server Error", {"Encapsulated": "null-body=0"})

    def send(self, status: str, headers: dict, body: bytes = b""):
        h = {"ISTag": ISTAG, "Server": "dlp-icap", "Connection": "keep-alive", **headers}
        self.wfile.write((status + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode() + body)
        self.wfile.flush()

    def one(self) -> bool:
        try:
            first, h = read_headers(self.rfile)
        except ConnectionError:
            return False
        method = first.split(" ", 1)[0].upper()
        if method == "OPTIONS":
            self.send("ICAP/1.0 200 OK", {"Methods": "REQMOD, RESPMOD", "Service": "DLP request and response inspection",
                                          "Allow": "204", "Preview": "4096", "Transfer-Preview": "*",
                                          "Options-TTL": "3600", "Max-Connections": "200",
                                          "Encapsulated": "null-body=0"})
            return True
        if method not in ("REQMOD", "RESPMOD"):
            raise IcapError(405, "Method Not Allowed")
        enc = parse_encapsulated(h.get("encapsulated", ""))
        parts, body, ieof, truncated, body_key = read_encapsulated(self.rfile, enc, self.server.max_body)
        if body_key and "preview" in h and not ieof:
            self.wfile.write(b"ICAP/1.0 100 Continue\r\n\r\n")
            self.wfile.flush()
            more, _, t2 = read_chunks(self.rfile, self.server.max_body - len(body))
            body, truncated = body + more, truncated or t2
        req_hdr, res_hdr = parts.get("req-hdr", b""), parts.get("res-hdr", b"")
        verdict = self.server.inspect(h, req_hdr, body, truncated, self.client_address[0],
                                      res_hdr=res_hdr, icap_method=method)
        if verdict is None:
            self._allow(h, parts, body, body_key, method)
            return True
        page = block_page(verdict)
        block_hdr = (f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"
                     f"Content-Length: {len(page)}\r\nCache-Control: no-store\r\n\r\n").encode()
        self.send("ICAP/1.0 200 OK", {"Encapsulated": f"res-hdr=0, res-body={len(block_hdr)}"},
                  block_hdr + f"{len(page):x}\r\n".encode() + page + b"\r\n0\r\n\r\n")
        return True

    def _allow(self, h: dict, parts: dict[str, bytes], body: bytes, body_key: str | None, method: str):
        if "204" in h.get("allow", "") or "preview" in h:
            self.send("ICAP/1.0 204 No Content", {"Encapsulated": "null-body=0"})
            return
        if method == "RESPMOD" or body_key == "res-body":
            hdr = parts.get("res-hdr", b"")
            if body_key == "res-body":
                chunk = f"{len(body):x}\r\n".encode() + body + b"\r\n" if body else b""
                self.send("ICAP/1.0 200 OK", {"Encapsulated": f"res-hdr=0, res-body={len(hdr)}"},
                          hdr + chunk + b"0\r\n\r\n")
            else:
                self.send("ICAP/1.0 200 OK", {"Encapsulated": f"res-hdr=0, null-body={len(hdr)}"}, hdr)
            return
        hdr = parts.get("req-hdr", b"")
        if body_key == "req-body":                          # client cannot take 204: echo the request unchanged
            chunk = f"{len(body):x}\r\n".encode() + body + b"\r\n" if body else b""
            self.send("ICAP/1.0 200 OK", {"Encapsulated": f"req-hdr=0, req-body={len(hdr)}"},
                      hdr + chunk + b"0\r\n\r\n")
        else:
            self.send("ICAP/1.0 200 OK", {"Encapsulated": f"req-hdr=0, null-body={len(hdr)}"}, hdr)


class IcapServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, svc, enforce: bool = False, max_body: int = 10 * 1024 * 1024,
                 principal: Principal | None = None):
        super().__init__(addr, IcapHandler)
        self.svc, self.enforce, self.max_body = svc, enforce, max_body
        self.principal = principal or Principal("icap-gateway", ["ingest_service"], [])
        self.lock = threading.Lock()
        self.stats = {"requests": 0, "incidents": 0, "blocked": 0, "uninspected": 0}

    def inspect(self, h: dict, req_hdr: bytes, body: bytes, truncated: bool, peer: str,
                res_hdr: bytes = b"", icap_method: str = "REQMOD") -> str | None:
        """Returns None to allow, or the incident id to block."""
        start = req_hdr if req_hdr else res_hdr
        line, _, rest = start.decode("latin-1").partition("\r\n")
        parts = line.split(" ")
        default = "GET" if icap_method == "RESPMOD" else "POST"
        method, url = (parts[0], parts[1]) if len(parts) >= 2 and not parts[0].startswith("HTTP/") else (default, "")
        hdrs = {}
        for l in rest.split("\r\n"):
            k, _, v = l.partition(":")
            if k:
                hdrs[k.strip().lower()] = v.strip()
        if not url:
            host_hdr = hdrs.get("host", "")
            url = f"/{icap_method.lower()}"
            if host_hdr:
                url = f"https://{host_hdr}{url}"
        host = hdrs.get("host") or (url.split("/")[2] if "://" in url else "")
        rec = {"source": "proxy", "id": f"ICAP-{uuid.uuid4().hex[:16]}",
               "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
               "user": user_from(h), "src_ip": h.get("x-client-ip") or peer, "host": host.split(":")[0],
               "url": url if "://" in url else f"https://{host}{url}", "method": method, "tls_inspected": True,
               "bytes_out": len(body) if body else int(hdrs.get("content-length") or 0), "category": None,
               "filename": "response-body" if icap_method == "RESPMOD" else "request-body"}
        if truncated:
            rec["tls_inspected"] = False                     # recorded as not inspectable (over the size limit)
        elif body:
            media_type = hdrs.get("content-type", "").partition(";")[0].strip().lower()
            if (icap_method == "REQMOD" and media_type == "application/x-www-form-urlencoded"
                    and hdrs.get("content-encoding", "identity").lower() == "identity"):
                # Inspect the submitted values. The proxy keeps the original wire bytes.
                body = unquote_to_bytes(body.replace(b"+", b" "))
            rec["body"] = body.decode("utf-8", "replace")
        with self.lock:
            self.stats["requests"] += 1
            self.stats["uninspected"] += int(truncated)
        if not body and not truncated:
            return None                                      # nothing leaves in a body-less request
        try:
            res = self.svc.ingest(Channel.NETWORK, json.dumps(rec), self.principal)
        except Exception:  # noqa: BLE001
            log.exception("icap ingest failed")
            return None
        d = (res.get("decisions") or [{}])[0]
        if d.get("incident"):
            with self.lock:
                self.stats["incidents"] += 1
        if self.enforce and d.get("effective_action") == "block" and d.get("mode") == "enforce":
            with self.lock:
                self.stats["blocked"] += 1
            return d.get("incident") or "blocked"
        return None


def serve(svc, host: str = "127.0.0.1", port: int = 1344) -> None:
    enforce = os.environ.get("DLP_ICAP_ENFORCE") == "1"
    srv = IcapServer((host, port), svc, enforce, int(os.environ.get("DLP_ICAP_MAX_BODY", str(10 * 1024 * 1024))))
    print(f"ICAP REQMOD/RESPMOD service on icap://{host}:{port}/reqmod and /respmod "
          f"({'ENFORCE' if enforce else 'monitor only'})")
    srv.serve_forever()
