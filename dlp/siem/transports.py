"""Syslog, HTTPS webhook, Splunk HEC, Elastic bulk, Azure Monitor, and file outputs."""
from __future__ import annotations

import json
import os
import socket
import ssl
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

def resolve_secret(env_name: str | None) -> str | None:
    if not env_name:
        return None
    return os.environ.get(env_name) or None


class RateLimiter:
    def __init__(self, per_sec: float | None):
        self.per_sec = float(per_sec) if per_sec and per_sec > 0 else None
        self._tokens = self.per_sec or 0.0
        self._last = time.monotonic()

    def wait(self) -> None:
        if not self.per_sec:
            return
        now = time.monotonic()
        self._tokens = min(self.per_sec, self._tokens + (now - self._last) * self.per_sec)
        self._last = now
        if self._tokens < 1:
            time.sleep((1 - self._tokens) / self.per_sec)
            self._tokens = 0
        else:
            self._tokens -= 1


def _connect_syslog(url: str, ca: str | None, cert: str | None, key: str | None) -> tuple[str, tuple, socket.socket]:
    u = urlparse(url if "://" in url else f"tcp://{url}")
    scheme = u.scheme or "tcp"
    addr = (u.hostname or "127.0.0.1", u.port or {"udp": 514, "tcp": 601, "tls": 6514}.get(scheme, 514))
    if scheme == "udp":
        return scheme, addr, socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock = socket.create_connection(addr, timeout=8.0)
    if scheme == "tls":
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        if cert and key:
            ctx.load_cert_chain(cert, key)
        sock = ctx.wrap_socket(sock, server_hostname=addr[0])
    return scheme, addr, sock


def syslog_send(url: str, line: str, *, ca: str | None, cert: str | None, key: str | None, rfc: str) -> None:
    """UDP/TCP/TLS syslog; TCP/TLS use RFC6587 octet counting."""
    if rfc == "3164" and not line.startswith("<"):
        line = f"<134>{time.strftime('%b %d %H:%M:%S')} dlp-siem: {line}"
    data = line.encode("utf-8")
    scheme, addr, sock = _connect_syslog(url, ca, cert, key)
    try:
        if scheme == "udp":
            sock.sendto(data[:8192], addr)
            return
        framed = str(len(data)).encode() + b" " + data
        sock.sendall(framed)
    finally:
        sock.close()


def https_webhook(url: str, body: dict | list, *, auth_env: str | None, timeout: float = 12.0) -> None:
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "dlp-siem/1.0"}
    secret = resolve_secret(auth_env)
    if secret:
        headers["Authorization"] = secret if secret.startswith("Bearer ") else f"Bearer {secret}"
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
        if r.status >= 300:
            raise OSError(f"webhook HTTP {r.status}")


def splunk_hec(url: str, events: list[dict], *, token_env: str, index: str | None, sourcetype: str | None) -> None:
    token = resolve_secret(token_env)
    if not token:
        raise OSError("Splunk HEC token env var not set")
    base = url.rstrip("/")
    if not base.endswith("/services/collector/event"):
        base = base + "/services/collector/event"
    for ev in events:
        payload = {"event": ev, "sourcetype": sourcetype or "smartdlp"}
        if index:
            payload["index"] = index
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            base, data=data, method="POST",
            headers={"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=12.0) as r:  # noqa: S310
            if r.status >= 300:
                raise OSError(f"HEC HTTP {r.status}")


def elastic_bulk(url: str, lines: list[str], *, auth_env: str | None, index: str) -> None:
    parts = []
    for line in lines:
        parts.append(json.dumps({"index": {"_index": index}}))
        parts.append(line)
    body = "\n".join(parts) + "\n"
    headers = {"Content-Type": "application/x-ndjson"}
    secret = resolve_secret(auth_env)
    if secret:
        headers["Authorization"] = (
            secret if secret.startswith("ApiKey ") or secret.startswith("Bearer ") else f"ApiKey {secret}"
        )
    endpoint = url.rstrip("/")
    if not endpoint.endswith("_bulk"):
        endpoint = endpoint + "/_bulk"
    req = urllib.request.Request(endpoint, data=body.encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=15.0) as r:  # noqa: S310
        if r.status >= 300:
            raise OSError(f"elastic bulk HTTP {r.status}")


def azure_log_ingestion(dce_url: str, rule_id: str, records: list[dict], *, auth_env: str) -> None:
    token = resolve_secret(auth_env)
    if not token:
        raise OSError("Azure log ingestion token env var not set")
    url = dce_url.rstrip("/") + "/dataCollectionRules/" + rule_id + "/streams/Custom-DLPLogs?api-version=2023-01-01"
    body = json.dumps(records).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=15.0) as r:  # noqa: S310
        if r.status >= 300:
            raise OSError(f"azure ingestion HTTP {r.status}")


def file_append(path: str, lines: list[str]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        for line in lines:
            f.write(line.rstrip("\n") + "\n")


def deliver_batch(config: dict, payloads: list[str]) -> None:
    transport = config.get("transport", "https_webhook")
    if transport.startswith("syslog"):
        scheme = {"syslog_udp": "udp", "syslog_tcp": "tcp", "syslog_tls": "tls"}.get(transport, "tcp")
        raw_url = config.get("url") or "127.0.0.1:514"
        url = raw_url if "://" in raw_url else f"{scheme}://{raw_url}"
        for line in payloads:
            syslog_send(
                url, line,
                ca=config.get("tls_ca_file"),
                cert=config.get("tls_cert_file"),
                key=config.get("tls_key_file"),
                rfc=config.get("syslog_rfc", "5424"),
            )
        return
    if transport == "file":
        file_append(config["file_path"], payloads)
        return
    if transport == "splunk_hec":
        events = [json.loads(x) if x.strip().startswith("{") else {"message": x} for x in payloads]
        splunk_hec(config["url"], events, token_env=config.get("auth_secret_env"), index=config.get("splunk_index"),
                   sourcetype=config.get("splunk_sourcetype"))
        return
    if transport == "elastic_bulk":
        elastic_bulk(config["url"], payloads, auth_env=config.get("auth_secret_env"),
                     index=config.get("elastic_index", "logs-dlp-default"))
        return
    if transport == "azure_log_ingestion":
        records = [json.loads(x) for x in payloads]
        azure_log_ingestion(config["azure_dce_url"], config["azure_dcr_rule_id"], records,
                            auth_env=config["auth_secret_env"])
        return
    body = {"events": [json.loads(x) if x.strip().startswith("{") else {"message": x} for x in payloads]}
    https_webhook(config["url"], body, auth_env=config.get("auth_secret_env"))