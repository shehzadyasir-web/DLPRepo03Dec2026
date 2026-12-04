"""Populate policy scope attributes (data_direction, device_type, protocol, encryption_state)."""
from __future__ import annotations

from .models import Channel, DlpEvent


def enrich_event(ev: DlpEvent, org_internal) -> None:
    """Mutates ev.attributes in place for Scope.matches."""
    a = ev.attributes
    if ev.channel == Channel.ENDPOINT:
        _endpoint(ev, a, org_internal)
    elif ev.channel == Channel.EMAIL:
        _email(ev, a, org_internal)
    elif ev.channel == Channel.CLOUD:
        _cloud(ev, a, org_internal)
    elif ev.channel == Channel.NETWORK:
        _network(ev, a, org_internal)


def _direction(external: bool) -> str:
    return "outbound" if external else "internal"


def _endpoint(ev: DlpEvent, a: dict, org_internal) -> None:
    et = ev.event_type
    dests = ev.destinations or ([ev.destination] if ev.destination else [])
    external = any(d and not org_internal(d) for d in dests) if dests else False
    if et == "file_copy":
        a["device_type"] = (ev.device or {}).get("kind") or a.get("device_type") or "usb_mass_storage"
        a["protocol"] = "mtp" if a.get("device_type") == "mtp_phone" else "usb"
        enc = (ev.device or {}).get("encryption")
        if enc is not None:
            a.setdefault("encryption_state", "encrypted" if enc else "unencrypted")
        elif a.get("encrypted"):
            a.setdefault("encryption_state", "unknown")
        a.setdefault("data_direction", "outbound")
    elif et in ("browser_upload", "browser_paste", "browser_form", "ai_prompt"):
        a["protocol"], a["device_type"], a["data_direction"] = "https", "browser", _direction(external)
    elif et in ("clipboard_copy", "rdp_clipboard"):
        a["protocol"], a["device_type"], a["data_direction"] = "clipboard", "desktop", "internal"
    elif et == "print_job":
        a["protocol"], a["device_type"], a["data_direction"] = "print", "printer", "outbound"
    elif et == "network_share_copy":
        a["protocol"], a["device_type"], a["data_direction"] = "smb", "server", _direction(external)
    elif et == "cloud_sync_copy":
        a["protocol"], a["device_type"], a["data_direction"] = "https", "sync_client", _direction(external)
    if not a.get("encryption_state") and ev.parts:
        if any(not p.inspectable and p.reason and "encrypt" in (p.reason or "").lower() for p in ev.parts):
            a.setdefault("encryption_state", "encrypted")
        else:
            a.setdefault("encryption_state", "unencrypted")


def _email(ev: DlpEvent, a: dict, org_internal) -> None:
    dests = ev.destinations or ([ev.destination] if ev.destination else [])
    external = any(d and not org_internal(str(d).split("@")[-1]) for d in dests if d)
    a.setdefault("protocol", "smtp")
    a.setdefault("device_type", "mail_gateway")
    a.setdefault("data_direction", _direction(external))
    a.setdefault("encryption_state", a.get("encryption_state", "unknown"))


def _cloud(ev: DlpEvent, a: dict, org_internal) -> None:
    dest = ev.destination or ""
    external = dest in ("public", "anyone") or (dest and not org_internal(dest))
    a.setdefault("protocol", "https")
    prot = (ev.attributes or {}).get("source", "")
    a.setdefault("device_type", "saas" if prot in {"m365", "gworkspace", "box", "slack"} else "cloud_storage")
    a.setdefault("data_direction", _direction(bool(external)))


def _network(ev: DlpEvent, a: dict, org_internal) -> None:
    dests = ev.destinations or ([ev.destination] if ev.destination else [])
    external = any(d and not org_internal(d) for d in dests)
    a.setdefault("protocol", a.get("protocol", "https"))
    a.setdefault("device_type", "proxy")
    a.setdefault("data_direction", _direction(external))