"""Network channel: proxy (content via ICAP), firewall, DNS and flow telemetry.

Native record formats are JSON objects with a `source` key. See
fixtures/network_events.jsonl and docs/INTEGRATIONS.md for the mapping to
real products.

Visibility rules
  * proxy + TLS inspected + body captured (ICAP REQMOD/RESPMOD)  -> CONTENT
  * proxy + TLS NOT inspected (bypass list, pinned app)   -> UNINSPECTABLE
  * firewall / flow                                       -> METADATA_ONLY
    (UDP/443 = QUIC, which most proxies cannot inspect    -> UNINSPECTABLE)
  * DNS                                                   -> METADATA_ONLY,
    with a tunnelling heuristic on query labels
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from ..detectors import shannon_entropy
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import Connector


def _lines(raw: Any) -> Iterable[dict]:
    if isinstance(raw, str):
        for line in raw.splitlines():
            if line.strip():
                obj = json.loads(line)
                yield from _expand_records(obj)
    elif isinstance(raw, dict):
        yield raw
    elif isinstance(raw, list):
        raise ValueError("network ingest expects a JSON object or NDJSON lines, not a JSON array")
    else:
        for item in raw:
            yield from _expand_records(item)


def _expand_records(obj: Any) -> Iterable[dict]:
    if isinstance(obj, list):
        raise ValueError("network ingest expects a JSON object or NDJSON lines, not a JSON array")
    if not isinstance(obj, dict):
        raise ValueError("network event must be a JSON object")
    yield obj


class NetworkConnector(Connector):
    id = "network-telemetry"
    channel = Channel.NETWORK
    capabilities = {
        "observe": ["proxy HTTP(S) requests", "firewall sessions", "DNS queries", "flow records (bytes out)"],
        "inspect": ["HTTP bodies/uploads via proxy ICAP where TLS is decrypted"],
        "block": ["proxy/SWG request block (ICAP 403) when TLS is decrypted"],
        "cannot": ["payload of TLS sessions without decryption", "QUIC/HTTP3 unless forced to TCP",
                   "traffic that bypasses the proxy (direct egress) - metadata only"],
    }

    def __init__(self, ip_user_map: dict[str, dict] | None = None):
        super().__init__()
        self.ip_user_map = ip_user_map or {}

    def _who(self, rec: dict) -> tuple[str | None, list[str]]:
        if rec.get("user"):
            return rec["user"], rec.get("groups", [])
        ident = self.ip_user_map.get(rec.get("src_ip", ""), {})
        return ident.get("user"), ident.get("groups", [])

    def _normalize(self, raw: Any) -> list[DlpEvent]:
        out = []
        for rec in _lines(raw):
            src = rec.get("source")
            fn = {"proxy": self._proxy, "firewall": self._firewall, "dns": self._dns, "netflow": self._flow}.get(src)
            if fn is None:
                raise ValueError(f"unknown network source: {src!r}")
            out.append(fn(rec))
        return out

    def _proxy(self, r: dict) -> DlpEvent:
        user, groups = self._who(r)
        parts, vis, attrs = [], Visibility.CONTENT, {"url": r.get("url"), "method": r.get("method"),
                                                       "category": r.get("category")}
        body = r.get("body")
        if not r.get("tls_inspected", True):
            vis = Visibility.UNINSPECTABLE
            attrs["uninspectable_reason"] = "TLS not decrypted at proxy (bypass/pinned); no authorized inspection point"
            parts.append(ContentPart(r.get("filename") or "request-body", None, r.get("bytes_out", 0),
                                     inspectable=False, reason=attrs["uninspectable_reason"]))
        elif body is not None:
            parts.append(ContentPart(r.get("filename") or "request-body", body, len(body.encode()),
                                     hashlib.sha256(body.encode()).hexdigest(), r.get("labels", [])))
        else:
            vis = Visibility.METADATA_ONLY
        et = "http_upload" if r.get("method", "GET").upper() in ("POST", "PUT", "PATCH") else "http_request"
        return DlpEvent(Channel.NETWORK, "proxy", et, r["ts"], user, groups, r.get("src_ip"), r.get("host"),
                        [r.get("host")] if r.get("host") else [], None, parts, vis, int(r.get("bytes_out", 0)),
                        r.get("id"), attrs)

    def _firewall(self, r: dict) -> DlpEvent:
        user, groups = self._who(r)
        dest = r.get("dst_host") or r.get("dst_ip")
        vis = Visibility.METADATA_ONLY
        attrs = {"dst_ip": r.get("dst_ip"), "dst_port": r.get("dst_port"), "proto": r.get("proto")}
        if str(r.get("proto", "")).lower() == "udp" and int(r.get("dst_port", 0)) == 443:
            vis = Visibility.UNINSPECTABLE
            attrs["uninspectable_reason"] = "QUIC (UDP/443) session; proxy cannot inspect"
        return DlpEvent(Channel.NETWORK, "firewall", "egress_session", r["ts"], user, groups, r.get("src_ip"),
                        dest, [dest] if dest else [], None, [], vis, int(r.get("bytes_out", 0)), r.get("id"), attrs)

    def _flow(self, r: dict) -> DlpEvent:
        user, groups = self._who(r)
        dest = r.get("dst_host") or r.get("dst_ip")
        return DlpEvent(Channel.NETWORK, "netflow", "flow", r["ts"], user, groups, r.get("src_ip"), dest,
                        [dest] if dest else [], None, [], Visibility.METADATA_ONLY, int(r.get("bytes_out", 0)),
                        r.get("id"), {"dst_port": r.get("dst_port"), "duration_s": r.get("duration_s")})

    @staticmethod
    def dns_tunnel_suspect(query: str) -> bool:
        labels = query.rstrip(".").split(".")
        if len(labels) < 3:
            return False
        sub = "".join(labels[:-2])
        return len(sub) >= 40 and shannon_entropy(sub) >= 3.5

    def _dns(self, r: dict) -> DlpEvent:
        user, groups = self._who(r)
        q = r.get("query", "")
        base = ".".join(q.rstrip(".").split(".")[-2:])
        suspect = self.dns_tunnel_suspect(q)
        return DlpEvent(Channel.NETWORK, "dns", "dns_tunnel_suspect" if suspect else "dns_query", r["ts"], user,
                        groups, r.get("src_ip"), base, [base], None, [], Visibility.METADATA_ONLY,
                        len(q), r.get("id"), {"query": q, "qtype": r.get("qtype")})
