"""Outbound integrations: SIEM (syslog, CEF or JSON), webhooks (generic JSON, Microsoft Teams, Slack) and e-mail
alerts to analysts. Improvement plan: SOC teams work in their SIEM, and nobody saw new incidents without opening the
console.

Everything is optional and configured by environment variables; with none set, nothing is sent:

| Variable                  | Meaning                                                                          |
|---------------------------|----------------------------------------------------------------------------------|
| DLP_SIEM_SYSLOG           | udp://host:514, tcp://host:601 or tls://host:6514 (RFC 5424 syslog)              |
| DLP_SIEM_FORMAT           | cef (default) or json                                                            |
| DLP_SIEM_AUDIT            | 1 = also forward every audit-log entry (PCI DSS 10.3.3: copy logs off the host)  |
| DLP_SIEM_TLS_CA           | CA bundle for tls:// (default: system trust store)                               |
| DLP_WEBHOOK_URL           | https URL; incidents at or above DLP_ALERT_MIN_SEVERITY are POSTed               |
| DLP_WEBHOOK_FORMAT        | generic (default), teams or slack                                                |
| DLP_ALERT_MIN_SEVERITY    | low, medium, high (default) or critical: threshold for webhook and e-mail alerts |
| DLP_SMTP_HOST / _PORT     | mail relay for alert e-mails (port default 587)                                  |
| DLP_SMTP_STARTTLS         | 1 (default) = STARTTLS before login; 0 = plain (internal relay only)             |
| DLP_SMTP_USER / _PASSWORD | optional relay login (from the secret manager)                                   |
| DLP_SMTP_FROM             | sender address                                                                   |
| DLP_ALERT_EMAIL_TO        | comma-separated recipients                                                       |
| DLP_CONSOLE_URL           | base URL put into alerts as a link to the incident                               |
| DLP_TICKET_WEBHOOK_URL    | optional https URL for ITSM ticket stub (high+ incidents)                        |
| DLP_ISOLATE_WEBHOOK_URL   | optional https URL stub when block/quarantine fires (critical)                     |

Privacy: messages carry the incident's metadata and matched rule names only - never evidence, samples, file
content or card numbers. Delivery runs on a background thread with a bounded queue and retries, so ingest never
waits on a slow SIEM or mail server; failures are counted and shown on the Health page.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import queue
import smtplib
import socket
import ssl
import threading
import time
import urllib.request
from email.message import EmailMessage
from typing import Any, Callable
from urllib.parse import urlparse

log = logging.getLogger("dlp.notify")

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CEF_SEVERITY = {"low": 3, "medium": 5, "high": 8, "critical": 10}
PRODUCT_VERSION = "1.0"

from .brand import CEF_PRODUCT, CEF_VENDOR, LEEF_PRODUCT, LEEF_VENDOR, PRODUCT_NAME


# ---------------------------------------------------------------------------- message builders (pure, unit-tested)
def incident_fields(inc: dict) -> dict:
    """The redacted view sent anywhere outside the DLP: no evidence, samples or content."""
    s = inc.get("summary") or {}
    return {
        "id": inc.get("id"), "created_at": inc.get("created_at"), "event_time": inc.get("event_ts"),
        "channel": inc.get("channel"), "event_type": inc.get("event_type"), "severity": inc.get("severity"),
        "user": inc.get("user"), "destination": inc.get("destination"), "host": s.get("host"),
        "rules": [{"id": r.get("id"), "name": r.get("name")} for r in inc.get("rules") or []],
        "data_types": sorted({f.get("detector") for f in s.get("findings") or [] if f.get("detector")}),
        "policy_action": inc.get("desired_action"), "applied_action": inc.get("effective_action"),
        "mode": inc.get("mode"), "simulated": bool(inc.get("simulated")), "outcome": inc.get("outcome"),
        "status": inc.get("status"), "compliance": inc.get("compliance") or [],
    }


def _cef_header(v: Any) -> str:
    return str(v if v is not None else "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _cef_ext(v: Any) -> str:
    return (str(v if v is not None else "").replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", " ").replace("\n", " "))


def cef_incident(f: dict) -> str:
    rule = (f["rules"] or [{"id": "unknown", "name": "DLP incident"}])[0]
    ext = {"rt": f.get("created_at"), "suser": f.get("user"), "dhost": f.get("destination"), "shost": f.get("host"),
           "cat": f.get("channel"), "act": f.get("applied_action"), "outcome": f.get("outcome"),
           "externalId": f.get("id"), "cs1Label": "rules", "cs1": ",".join(r["id"] for r in f["rules"]),
           "cs2Label": "dataTypes", "cs2": ",".join(f["data_types"]), "cs3Label": "mode", "cs3": f.get("mode"),
           "cs4Label": "policyAction", "cs4": f.get("policy_action"),
           "cs5Label": "simulated", "cs5": str(f.get("simulated")).lower()}
    return (f"CEF:0|{CEF_VENDOR}|{CEF_PRODUCT}|{PRODUCT_VERSION}|{_cef_header(rule['id'])}|{_cef_header(rule['name'])}|"
            f"{CEF_SEVERITY.get(f.get('severity'), 5)}|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext.items()
                                                                  if v not in (None, "")))


def cef_audit(e: dict) -> str:
    d = {k: v for k, v in (e.get("detail") or {}).items() if k != "origin"}
    o = (e.get("detail") or {}).get("origin") or {}
    ext = {"rt": e.get("ts"), "suser": e.get("actor"), "src": o.get("ip"), "act": e.get("action"),
           "duid": e.get("target"), "msg": json.dumps(d, sort_keys=True, default=str)[:1000],
           "cs1Label": "auditHash", "cs1": e.get("hash")}
    sev = 7 if e.get("action") in ("access.denied", "agent.tamper") else 3
    return (f"CEF:0|{CEF_VENDOR}|{CEF_PRODUCT}|{PRODUCT_VERSION}|audit:{_cef_header(e.get('action'))}|"
            f"Audit {_cef_header(e.get('action'))}|{sev}|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext.items()
                                                                     if v not in (None, "")))


def leef_incident(f: dict) -> str:
    """IBM QRadar LEEF 2.0 (subset). Sent on the same syslog transport as CEF when enabled."""
    rule = (f["rules"] or [{"id": "unknown", "name": "DLP incident"}])[0]
    fields = {
        "devTime": f.get("created_at", ""),
        "usrName": f.get("user", ""),
        "src": f.get("host", ""),
        "dst": f.get("destination", ""),
        "cat": f.get("channel", ""),
        "sev": CEF_SEVERITY.get(f.get("severity"), 5),
        "policy": rule.get("id", ""),
        "policyName": rule.get("name", ""),
        "incidentId": f.get("id", ""),
        "mode": f.get("mode", ""),
        "action": f.get("applied_action", ""),
        "dataTypes": ",".join(f.get("data_types") or []),
    }
    body = "\t".join(f"{k}={_cef_ext(v)}" for k, v in fields.items() if v not in (None, ""))
    return f"LEEF:2.0|{LEEF_VENDOR}|{LEEF_PRODUCT}|{PRODUCT_VERSION}|{rule.get('id', 'incident')}|{body}"


def syslog_frame(msg: str, severity: str = "high", app: str = "dlp", host: str | None = None) -> str:
    """RFC 5424 line: facility local4 (20), severity mapped from the incident's."""
    sev = {"critical": 2, "high": 3, "medium": 4, "low": 5}.get(severity, 6)
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return f"<{20 * 8 + sev}>1 {ts} {host or socket.gethostname()} {app} - - - {msg}"


def webhook_body(f: dict, fmt: str, console_url: str | None) -> dict:
    link = f"{console_url.rstrip('/')}/#incident={f['id']}" if console_url else None
    rules = ", ".join(f"{r['id']} {r['name']}" for r in f["rules"])
    title = f"{PRODUCT_NAME} {f['severity']} incident {f['id']}: {rules or 'policy match'}"
    lines = [f"User: {f.get('user') or '-'}", f"Channel: {f.get('channel')} ({f.get('event_type')})",
             f"Destination: {f.get('destination') or '-'}",
             f"Action: {f.get('policy_action')} -> {f.get('applied_action')} ({f.get('mode')} mode)",
             f"Outcome: {f.get('outcome')}", f"Data types: {', '.join(f['data_types']) or '-'}"]
    if fmt == "slack":
        return {"text": title + "\n" + "\n".join(lines) + (f"\n<{link}|Open in {PRODUCT_NAME}>" if link else "")}
    if fmt == "teams":   # Adaptive Card through a Teams workflow / incoming webhook
        body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True}] + \
               [{"type": "TextBlock", "text": ln, "wrap": True, "spacing": "None"} for ln in lines]
        card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": body}
        if link:
            card["actions"] = [{"type": "Action.OpenUrl", "title": f"Open in {PRODUCT_NAME}", "url": link}]
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                    "content": card}]}
    return {"event": "dlp.incident.created", "incident": f, "link": link}


# ---------------------------------------------------------------------------- transports
class SyslogSender:
    def __init__(self, url: str, ca_file: str | None = None, timeout: float = 5.0):
        u = urlparse(url)
        if u.scheme not in ("udp", "tcp", "tls") or not u.hostname:
            raise ValueError("DLP_SIEM_SYSLOG must be udp://host:port, tcp://host:port or tls://host:port")
        self.scheme, self.addr, self.timeout = u.scheme, (u.hostname, u.port or (6514 if u.scheme == "tls" else 514)), timeout
        self.ca_file = ca_file
        self._sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        if self.scheme == "udp":
            return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s = socket.create_connection(self.addr, timeout=self.timeout)
        if self.scheme == "tls":
            ctx = ssl.create_default_context(cafile=self.ca_file)
            s = ctx.wrap_socket(s, server_hostname=self.addr[0])
        return s

    def send(self, line: str) -> None:
        data = line.encode("utf-8")
        if self.scheme == "udp":
            with self._connect() as s:
                s.sendto(data[:8192], self.addr)
            return
        framed = str(len(data)).encode() + b" " + data          # RFC 6587 octet counting
        for attempt in (1, 2):                                   # reconnect once on a dropped connection
            try:
                if self._sock is None:
                    self._sock = self._connect()
                self._sock.sendall(framed)
                return
            except OSError:
                self.close()
                if attempt == 2:
                    raise

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


def post_json(url: str, body: dict, timeout: float = 10.0) -> None:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "dlp-console/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status >= 300:
            raise OSError(f"webhook answered HTTP {r.status}")


# ---------------------------------------------------------------------------- the notifier
class Notifier:
    def __init__(self, env: dict | None = None, sender_factory: Callable[..., Any] = SyslogSender,
                 post: Callable[[str, dict], None] = post_json, smtp_factory: Callable[..., Any] = smtplib.SMTP,
                 db: Any = None):
        e = env or {}
        self._db = db
        default_durable = "1" if e.get("DLP_ENV") == "production" else "0"
        self._durable = e.get("DLP_NOTIFY_DURABLE", default_durable) == "1" and db is not None
        self.siem_url = e.get("DLP_SIEM_SYSLOG") or None
        self.siem_format = (e.get("DLP_SIEM_FORMAT") or "cef").lower()
        self.siem_audit = e.get("DLP_SIEM_AUDIT") == "1"
        self.webhook = e.get("DLP_WEBHOOK_URL") or None
        self.webhook_format = (e.get("DLP_WEBHOOK_FORMAT") or "generic").lower()
        self.min_rank = SEVERITY_RANK.get((e.get("DLP_ALERT_MIN_SEVERITY") or "high").lower(), 3)
        self.smtp_host = e.get("DLP_SMTP_HOST") or None
        self.smtp_port = int(e.get("DLP_SMTP_PORT") or 587)
        self.smtp_starttls = e.get("DLP_SMTP_STARTTLS", "1") != "0"
        self.smtp_user, self.smtp_password = e.get("DLP_SMTP_USER"), e.get("DLP_SMTP_PASSWORD")
        self.mail_from = e.get("DLP_SMTP_FROM") or "dlp@localhost"
        self.mail_to = [x.strip() for x in (e.get("DLP_ALERT_EMAIL_TO") or "").split(",") if x.strip()]
        self.console_url = e.get("DLP_CONSOLE_URL") or None
        if self.siem_format not in ("cef", "leef", "json"):
            raise ValueError("DLP_SIEM_FORMAT must be cef, leef, or json")
        self.ticket_webhook = e.get("DLP_TICKET_WEBHOOK_URL") or None
        self.isolate_webhook = e.get("DLP_ISOLATE_WEBHOOK_URL") or None
        if self.webhook_format not in ("generic", "teams", "slack"):
            raise ValueError("DLP_WEBHOOK_FORMAT must be generic, teams or slack")
        if self.webhook and not (self.webhook.startswith("https://") or e.get("DLP_DEV_MODE") == "1"):
            raise ValueError("DLP_WEBHOOK_URL must be https:// (http only in development)")
        self._post, self._smtp_factory = post, smtp_factory
        self._siem = sender_factory(self.siem_url, e.get("DLP_SIEM_TLS_CA") or None) if self.siem_url else None
        self.stats = {"queued": 0, "sent": 0, "failed": 0, "dropped": 0, "last_error": None, "last_error_at": None}
        self._q: queue.Queue = queue.Queue(maxsize=10000)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._closed = False

    @classmethod
    def from_env(cls, db: Any = None) -> "Notifier":
        import os
        return cls(dict(os.environ), db=db)

    @property
    def enabled(self) -> bool:
        return bool(self._siem or self.webhook or (self.smtp_host and self.mail_to)
                    or self.ticket_webhook or self.isolate_webhook)

    def status(self) -> dict:
        from . import outbox
        depth = outbox.depth(self._db) if self._durable else self._q.qsize()
        return {"siem": f"{self.siem_format} via {urlparse(self.siem_url).scheme}" if self.siem_url else None,
                "siem_audit": self.siem_audit and bool(self.siem_url),
                "webhook": self.webhook_format if self.webhook else None,
                "email_recipients": len(self.mail_to) if self.smtp_host else 0,
                "alert_min_severity": next(k for k, v in SEVERITY_RANK.items() if v == self.min_rank),
                "durable_outbox": self._durable, "queue_depth": depth, **self.stats}

    # -- producers (called on the request thread; never block, never raise)
    def incident(self, inc: dict) -> None:
        if not inc:
            return
        f = incident_fields(inc)
        self._response_hooks(f, inc)
        if not self.enabled:
            return
        if self._siem:
            if self.siem_format == "cef":
                line = cef_incident(f)
            elif self.siem_format == "leef":
                line = leef_incident(f)
            else:
                line = json.dumps({"type": "dlp_incident", **f}, default=str)
            self._put(("siem", syslog_frame(line, f.get("severity") or "medium")))
        if SEVERITY_RANK.get(f.get("severity"), 0) >= self.min_rank:
            if self.webhook:
                self._put(("webhook", webhook_body(f, self.webhook_format, self.console_url)))
            if self.smtp_host and self.mail_to:
                self._put(("email", f))

    def _response_hooks(self, f: dict, inc: dict) -> None:
        """Phase 1 automated-response stubs (ITSM ticket + endpoint isolate webhook)."""
        if self.ticket_webhook and SEVERITY_RANK.get(f.get("severity"), 0) >= SEVERITY_RANK["high"]:
            self._put(("ticket_webhook", {"incident_id": f.get("id"), "severity": f.get("severity"),
                                          "user": f.get("user"), "host": f.get("host"),
                                          "rules": f.get("rules"), "channel": f.get("channel"),
                                          "action": f.get("applied_action"), "status": "open"}))
        act = (f.get("applied_action") or "").lower()
        if (self.isolate_webhook and f.get("severity") == "critical"
                and act in ("block", "quarantine")):
            self._put(("isolate_webhook", {"incident_id": f.get("id"), "host": f.get("host"),
                                           "user": f.get("user"), "action": act, "status": "requested"}))

    def audit(self, entry: dict) -> None:
        if not (self._siem and self.siem_audit):
            return
        line = cef_audit(entry) if self.siem_format == "cef" else json.dumps({"type": "dlp_audit", **entry}, default=str)
        sev = "high" if entry.get("action") in ("access.denied", "agent.tamper") else "low"
        self._put(("siem", syslog_frame(line, sev, app="dlp-audit")))

    def _put(self, item) -> None:
        if self._durable:
            from . import outbox
            kind, payload = item
            body = {"line": payload} if kind == "siem" else payload
            outbox.enqueue(self._db, kind, body)
            self.stats["queued"] += 1
            self._ensure_worker()
            return
        try:
            self._q.put_nowait(item)
            self.stats["queued"] += 1
        except queue.Full:
            self.stats["dropped"] += 1
            return
        self._ensure_worker()

    # -- delivery (background thread)
    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="dlp-notify", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        if self._durable:
            from . import outbox
            while not self._stop.is_set():
                row = outbox.claim_one(self._db)
                if not row:
                    if self._stop.wait(0.5):
                        break
                    continue
                kind, payload = row["kind"], row["payload"]
                item = (kind, payload["line"] if kind == "siem" else payload)
                if self._deliver_with_retry(item, attempts=3):
                    outbox.mark_sent(self._db, row["id"])
                else:
                    outbox.mark_failed(self._db, row["id"], row["attempts"],
                                       self.stats.get("last_error") or "delivery failed")
            return
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._q.task_done()
                break
            try:
                self._deliver_with_retry(item)
            finally:
                self._q.task_done()

    def close(self, timeout: float = 2.0) -> None:
        """Stop the background worker (tests and graceful shutdown)."""
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if not self._durable:
            try:
                self._q.put_nowait(None)
            except queue.Full:
                pass
        with self._lock:
            t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout)

    def _deliver_with_retry(self, item, attempts: int = 3) -> bool:
        for i in range(attempts):
            try:
                self._deliver(item)
                self.stats["sent"] += 1
                return True
            except Exception as e:  # noqa: BLE001 - any transport error: retry, then count
                err = f"{item[0]}: {e}"
                if i == attempts - 1:
                    self.stats["failed"] += 1
                    self.stats["last_error"] = err[:300]
                    self.stats["last_error_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
                    log.warning("notification failed", extra={"fields": {"error": err[:300]}})
                    return False
                time.sleep(0.5 * (2 ** i))
        return False

    def _deliver(self, item) -> None:
        kind, payload = item
        if kind == "siem":
            self._siem.send(payload)
        elif kind == "webhook":
            self._post(self.webhook, payload)
        elif kind == "email":
            self._send_mail(payload)
        elif kind == "ticket_webhook":
            from .response_actions import TicketService
            ts = TicketService()
            if ts.enabled:
                ts.create(payload, "notifier")
            elif self.ticket_webhook:
                self._post(self.ticket_webhook, {"type": "dlp_ticket", **payload})
        elif kind == "isolate_webhook" and self.isolate_webhook:
            self._post(self.isolate_webhook, {"type": "dlp_isolate_stub", **payload})

    def _send_mail(self, f: dict) -> None:
        m = EmailMessage()
        rules = ", ".join(r["id"] for r in f["rules"])
        m["Subject"] = f"[{PRODUCT_NAME} {f['severity']}] {f['id']} {rules}"
        m["From"], m["To"] = self.mail_from, ", ".join(self.mail_to)
        link = f"{self.console_url.rstrip('/')}/#incident={f['id']}" if self.console_url else "(set DLP_CONSOLE_URL)"
        m.set_content("\n".join([
            f"A {f['severity']} data loss prevention incident was recorded.", "",
            f"Incident:    {f['id']}", f"Rules:       {', '.join(r['id'] + ' ' + (r['name'] or '') for r in f['rules'])}",
            f"User:        {f.get('user') or '-'}", f"Channel:     {f.get('channel')} ({f.get('event_type')})",
            f"Destination: {f.get('destination') or '-'}",
            f"Action:      {f.get('policy_action')} -> {f.get('applied_action')} ({f.get('mode')} mode)",
            f"Outcome:     {f.get('outcome')}", f"Data types:  {', '.join(f['data_types']) or '-'}", "",
            f"Open it in the console: {link}", "",
            "This message contains no evidence or file content; open the console to investigate."]))
        with self._smtp_factory(self.smtp_host, self.smtp_port, timeout=15) as s:
            if self.smtp_starttls:
                s.starttls(context=ssl.create_default_context())
            if self.smtp_user and self.smtp_password:
                s.login(self.smtp_user, self.smtp_password)
            s.send_message(m)

    def flush(self, timeout: float = 10.0) -> bool:
        """Test helper: wait until the queue is empty."""
        end = time.time() + timeout
        while time.time() < end:
            if self._q.unfinished_tasks == 0:
                return True
            time.sleep(0.02)
        return False
