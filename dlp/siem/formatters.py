"""CEF, LEEF, RFC5424 structured data, and ECS-aligned JSON formatters."""
from __future__ import annotations

import datetime as dt
import json
from typing import Any

from ..brand import LEEF_PRODUCT, LEEF_VENDOR
from ..notify import CEF_SEVERITY, PRODUCT_VERSION, cef_audit, cef_incident, incident_fields, leef_incident, syslog_frame

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _cef_ext(v: Any) -> str:
    return (str(v if v is not None else "").replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", " ").replace("\n", " "))


def leef_audit(e: dict) -> str:
    d = {k: v for k, v in (e.get("detail") or {}).items() if k != "origin"}
    o = (e.get("detail") or {}).get("origin") or {}
    fields = {
        "devTime": e.get("ts", ""),
        "usrName": e.get("actor", ""),
        "src": o.get("ip", ""),
        "cat": e.get("action", ""),
        "sev": 7 if e.get("action") in ("access.denied", "agent.tamper") else 3,
        "target": e.get("target", ""),
        "msg": json.dumps(d, sort_keys=True, default=str)[:1000],
        "auditHash": e.get("hash", ""),
    }
    body = "\t".join(f"{k}={_cef_ext(v)}" for k, v in fields.items() if v not in (None, ""))
    act = str(e.get("action") or "audit")
    return f"LEEF:2.0|{LEEF_VENDOR}|{LEEF_PRODUCT}|{PRODUCT_VERSION}|audit:{act}|{body}"


def ecs_event(kind: str, payload: dict, *, hostname: str | None = None) -> dict:
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if kind == "incident":
        f = payload if payload.get("id") and payload.get("channel") is not None else incident_fields(payload)
        rule = (f.get("rules") or [{"id": "unknown", "name": "DLP"}])[0]
        return {
            "@timestamp": f.get("created_at") or now,
            "event.kind": "event",
            "event.category": ["intrusion_detection"],
            "event.type": ["info"],
            "event.action": f.get("applied_action") or "alert",
            "event.severity": SEVERITY_RANK.get(str(f.get("severity") or "medium"), 2),
            "event.dataset": "dlp.incident",
            "event.outcome": f.get("outcome") or "unknown",
            "rule.id": rule.get("id"),
            "rule.name": rule.get("name"),
            "user.name": f.get("user"),
            "host.name": f.get("host") or hostname,
            "destination.address": f.get("destination"),
            "labels.channel": f.get("channel"),
            "labels.event_type": f.get("event_type"),
            "labels.data_types": f.get("data_types") or [],
            "labels.incident_id": f.get("id"),
            "labels.mode": f.get("mode"),
            "labels.simulated": f.get("simulated"),
        }
    e = payload
    o = (e.get("detail") or {}).get("origin") or {}
    return {
        "@timestamp": e.get("ts") or now,
        "event.kind": "event",
        "event.category": ["authentication" if "auth" in str(e.get("action")) else "process"],
        "event.type": ["info"],
        "event.action": e.get("action"),
        "event.dataset": "dlp.audit",
        "user.name": e.get("actor"),
        "source.ip": o.get("ip"),
        "labels.audit_target": e.get("target"),
        "labels.audit_hash": e.get("hash"),
        "labels.detail": {k: v for k, v in (e.get("detail") or {}).items() if k != "origin"},
    }


def rfc5424_structured(kind: str, payload: dict, *, hostname: str | None = None) -> str:
    if kind == "incident":
        f = payload if payload.get("id") else incident_fields(payload)
        sd = " ".join(
            f'{k}="{_cef_ext(v)}"'
            for k, v in (
                ("kind", "incident"),
                ("id", f.get("id")),
                ("severity", f.get("severity")),
                ("channel", f.get("channel")),
                ("user", f.get("user")),
                ("destination", f.get("destination")),
                ("action", f.get("applied_action")),
            )
            if v not in (None, "")
        )
        sev = str(f.get("severity") or "medium")
        msg = f"[dlp@32473 {sd}] DLP incident {f.get('id')}"
    else:
        e = payload
        sd = " ".join(
            f'{k}="{_cef_ext(v)}"'
            for k, v in (
                ("kind", "audit"),
                ("action", e.get("action")),
                ("actor", e.get("actor")),
                ("target", e.get("target")),
            )
            if v not in (None, "")
        )
        sev = "high" if e.get("action") in ("access.denied", "agent.tamper") else "low"
        msg = f"[dlp@32473 {sd}] audit {e.get('action')}"
    return syslog_frame(msg, sev, app="dlp-siem", host=hostname)


def format_payload(kind: str, raw: dict, fmt: str, *, hostname: str | None = None) -> str:
    fmt = (fmt or "json_ecs").lower()
    if fmt == "cef":
        return cef_audit(raw) if kind == "audit" else cef_incident(
            raw if raw.get("id") else incident_fields(raw))
    if fmt == "leef":
        return leef_audit(raw) if kind == "audit" else leef_incident(
            raw if raw.get("id") else incident_fields(raw))
    if fmt in ("json", "json_ecs"):
        return json.dumps(ecs_event(kind, raw, hostname=hostname), default=str)
    if fmt == "rfc5424_sd":
        return rfc5424_structured(kind, raw, hostname=hostname)
    raise ValueError(f"unsupported SIEM format: {fmt}")