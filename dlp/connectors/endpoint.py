"""Endpoint channel: removable media on managed endpoints.

Native events come from an endpoint agent / EDR / MDM (see
docs/INTEGRATIONS.md). Two event types:

  device_mount  - a removable device connected (USB mass storage, MTP phone,
                  SD card, Thunderbolt/NVMe enclosure, ...)
  file_copy     - a file written to a removable volume, with hash and, where
                  the agent supports it, extracted text

Coverage differs by OS and device type; `OS_COVERAGE` is the source of
truth and is rendered into the coverage matrix.
"""
from __future__ import annotations

import json
from typing import Any

from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import Connector

# observe = connection seen, copy = file-write events, content = agent can read file content,
# block = the transfer can be stopped. "partial" means vendor/agent dependent; "after_write" means the file
# reaches the device and is then removed (incident outcome removed_after_write), i.e. NOT pre-write blocking.
# Windows = this product's agent (agent/); pre-write USB blocking needs a signed minifilter or Defender/Intune
# Device Control. macOS / Linux rows describe what an EDR/MDM feed can report - there is no agent of ours there.
OS_COVERAGE: dict[str, dict[str, dict[str, str]]] = {
    "windows": {
        "usb_mass_storage": {"observe": "yes", "copy": "yes", "content": "yes", "block": "after_write"},
        "mtp_phone":        {"observe": "no", "copy": "no", "content": "no", "block": "no"},
        "sd_card":          {"observe": "yes", "copy": "yes", "content": "yes", "block": "after_write"},
        "thunderbolt_nvme": {"observe": "yes", "copy": "yes", "content": "yes", "block": "after_write"},
        "bluetooth_obex":   {"observe": "no", "copy": "no", "content": "no", "block": "no"},
        "optical":          {"observe": "partial", "copy": "partial", "content": "no", "block": "no"},
    },
    "macos": {
        "usb_mass_storage": {"observe": "yes", "copy": "yes", "content": "yes", "block": "yes"},
        "mtp_phone":        {"observe": "partial", "copy": "no", "content": "no", "block": "partial"},
        "sd_card":          {"observe": "yes", "copy": "yes", "content": "yes", "block": "yes"},
        "thunderbolt_nvme": {"observe": "yes", "copy": "yes", "content": "yes", "block": "yes"},
        "bluetooth_obex":   {"observe": "partial", "copy": "no", "content": "no", "block": "partial"},
        "optical":          {"observe": "yes", "copy": "no", "content": "no", "block": "partial"},
    },
    "linux": {
        "usb_mass_storage": {"observe": "yes", "copy": "yes", "content": "partial", "block": "yes"},
        "mtp_phone":        {"observe": "yes", "copy": "no", "content": "no", "block": "yes"},
        "sd_card":          {"observe": "yes", "copy": "yes", "content": "partial", "block": "yes"},
        "thunderbolt_nvme": {"observe": "yes", "copy": "yes", "content": "partial", "block": "partial"},
        "bluetooth_obex":   {"observe": "partial", "copy": "no", "content": "no", "block": "partial"},
        "optical":          {"observe": "yes", "copy": "no", "content": "no", "block": "partial"},
    },
}


# endpoint event types beyond removable media (see docs/AGENT.md "channels")
CONTENT_EVENTS = {"browser_upload", "browser_paste", "browser_form", "ai_prompt", "network_share_copy", "cloud_sync_copy", "print_job",
                  "log_sensitive_data",
                  # dlp-clipguard.exe (native C++ user-session component, agent/native/)
                  "clipboard_copy", "rdp_clipboard",
                  "violation_screenshot",  # Phase 2: image at violation moment (policy screenshot_on_violation)
                  # fail-open: MV3 extension (~15 s) or clipguard (~10 s) allowed without a verdict
                  "inspection_missed"}


def _clipboard_image_ocr_enabled(policy_raw: dict | None) -> bool:
    if not policy_raw:
        return False
    return bool(((policy_raw.get("endpoint") or {}).get("clipboard") or {}).get("image_ocr_enabled", False))


def _server_extract(r: dict):
    """PDF / image bytes sent by the agent (<= 5 MB): text layer or OCR in a sandboxed child process."""
    import base64
    from .. import extract as X
    b64 = r.get("file_b64") or r.get("image_b64")
    if not b64:
        return X.Extracted(None, "no file payload")
    try:
        data = base64.b64decode(b64, validate=True)
    except Exception:  # noqa: BLE001
        return X.Extracted(None, "invalid file encoding")
    if len(data) > 5 << 20:
        return X.Extracted(None, "file larger than the server extraction limit")
    name = r.get("dst_path") or r.get("file") or ("clipboard.png" if r.get("image_b64") else "file")
    return X.extract(name, data)


def _agent_ctx(r: dict) -> dict:
    """Fields an agent reports about the transfer itself (see dlp/store.py OUTCOMES)."""
    return {k: r[k] for k in ("outcome", "outcome_detail", "offline", "agent_policy_version", "channel_detail",
                              "app", "justification", "inspection_ms", "miss_reason", "missed_kind")
            if r.get(k) is not None}


def device_id(dev: dict) -> str:
    return f"{dev.get('vid', '?')}:{dev.get('pid', '?')}:{dev.get('serial', '?')}".lower()


class EndpointConnector(Connector):
    id = "endpoint-agent"
    channel = Channel.ENDPOINT
    capabilities = {
        "observe": ["removable device connect (vid/pid/serial/class)", "file writes to removable volumes"],
        "inspect": ["file content via agent where OS/device supports it (see OS_COVERAGE)"],
        "block": ["removable media, shares, sync folders: removal after write (file reaches the device first)",
                  "browser upload / paste / AI prompt: blocked before submission (extension + agent)",
                  "desktop / RDP clipboard: text taken off the clipboard before paste (dlp-clipguard.exe)",
                  "pre-write USB blocking: not available (needs a signed minifilter or Defender/Intune Device Control)"],
        "cannot": ["unmanaged devices", "MTP phones and Bluetooth transfers", "content of encrypted files",
                   "print content (metadata only)", "screen capture / screen sharing / photos of screen",
                   "desktop messaging and AI apps"],
        "os_coverage": OS_COVERAGE,
    }

    def __init__(self) -> None:
        super().__init__()
        self._mounted: dict[tuple[str, str], dict] = {}   # (host, device_id) -> device
        self._policy_raw: dict | None = None

    # outcomes the agent reports after acting on the PC itself (not a server-side "would apply")
    AGENT_OUTCOMES = {"completed", "removed_after_write", "blocked", "allowed_override"}

    def enforce(self, decision):
        """The endpoint agent enforces on the PC and reports the outcome. Such an incident is NOT simulated (found on
        the Hyper-V pilot: real removals were shown as "[SIMULATED] would apply ..."). Events without an agent
        outcome (EDR/MDM feeds, the demo) keep the simulated default."""
        a = decision.event.attributes or {}
        out = a.get("outcome")
        if decision.event.source != "endpoint-agent" or out not in self.AGENT_OUTCOMES:
            return super().enforce(decision)
        from .base import EnforcementResult
        decision.simulated = False
        detail = f"applied on the endpoint by the agent: {out}"
        if a.get("outcome_detail"):
            detail += f" ({str(a['outcome_detail'])[:200]})"
        return EnforcementResult(self.id, decision.action, decision.effective_action, False, detail)

    def _normalize(self, raw: Any) -> list[DlpEvent]:
        if isinstance(raw, str):
            recs = [json.loads(l) for l in raw.splitlines() if l.strip()]
        elif isinstance(raw, dict):
            recs = [raw]
        else:
            recs = list(raw)
        return [self._one(r) for r in recs]

    def _coverage(self, os_name: str, kind: str) -> dict[str, str]:
        return OS_COVERAGE.get(os_name, {}).get(kind, {"observe": "no", "copy": "no", "content": "no", "block": "no"})

    def _one(self, r: dict) -> DlpEvent:
        os_name = r.get("os", "unknown").lower()
        if r["type"] == "device_mount":
            dev = dict(r["device"])
            dev["id"] = device_id(dev)
            self._mounted[(r["host"], dev["id"])] = dev
            return DlpEvent(Channel.ENDPOINT, "endpoint-agent", "device_mount", r["ts"], r.get("user"),
                            r.get("groups", []), r["host"], dev["id"], [dev["id"]], dev, [],
                            Visibility.METADATA_ONLY, 0, r.get("id"),
                            {"os": os_name, "coverage": self._coverage(os_name, dev.get("kind", "")),
                             "device_group": r.get("device_group")})
        if r["type"] == "file_copy":
            dev_id = r.get("device_id") or device_id(r.get("device", {}))
            dev = self._mounted.get((r["host"], dev_id)) or {**r.get("device", {}), "id": dev_id}
            cov = self._coverage(os_name, dev.get("kind", "usb_mass_storage"))
            name = r.get("dst_path") or r.get("file", "file")
            if r.get("encrypted"):
                part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []), False,
                                   "file is encrypted")
                vis = Visibility.UNINSPECTABLE
            elif r.get("content") is None and r.get("file_b64") and cov["content"] != "no":
                got = _server_extract(r)
                part = ContentPart(name, got.text, r.get("size", 0), r.get("sha256"), r.get("labels") or [],
                                   got.text is not None, None if got.text is not None else got.reason)
                vis = Visibility.CONTENT if got.text is not None else Visibility.METADATA_ONLY
            elif r.get("content") is not None and cov["content"] != "no":
                part = ContentPart(name, r["content"], r.get("size", len(r["content"])), r.get("sha256"),
                                   (r.get("labels") or []))
                vis = Visibility.CONTENT
            else:
                reason = (f"agent cannot read content for {dev.get('kind')} on {os_name}" if cov["content"] == "no"
                          else "agent reported hash/metadata only (content not extracted)")
                part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []), False, reason)
                vis = Visibility.METADATA_ONLY
            return DlpEvent(Channel.ENDPOINT, "endpoint-agent", "file_copy", r["ts"], r.get("user"),
                            r.get("groups", []), r["host"], dev_id, [dev_id], dev, [part], vis,
                            int(r.get("size", 0)), r.get("id"),
                            {"os": os_name, "src_path": r.get("src_path"), "coverage": cov,
                             "device_group": r.get("device_group"), **_agent_ctx(r)})
        if r["type"] == "violation_screenshot":
            dest = str(r.get("destination") or r.get("app") or "screen-capture")[:300]
            attrs = {"os": os_name, "app": r.get("app"), "mime": r.get("mime", "image/png"),
                     "screenshot_b64": r.get("screenshot_b64"), "device_group": r.get("device_group"), **_agent_ctx(r)}
            part = ContentPart("screenshot", r.get("content"), 0, None, [], bool(r.get("content")),
                               None if r.get("content") else "screenshot metadata only")
            vis = Visibility.CONTENT if part.text else Visibility.METADATA_ONLY
            return DlpEvent(Channel.ENDPOINT, "endpoint-agent", "violation_screenshot", r["ts"], r.get("user"),
                            r.get("groups", []), r["host"], dest, [dest], None, [part], vis, int(r.get("size", 0)),
                            r.get("id"), attrs)
        if r["type"] in CONTENT_EVENTS:
            # browser / AI / clipboard (extension -> native host) and other endpoint destinations
            dest = str(r.get("destination") or r.get("domain") or r.get("share") or r.get("printer") or "unknown")[:300]
            name = r.get("file") or r.get("dst_path") or r["type"]
            text = r.get("content")
            if r.get("image_b64") and r["type"] in (
                "clipboard_copy", "rdp_clipboard", "browser_paste", "browser_upload",
            ):
                ocr_on = _clipboard_image_ocr_enabled(self._policy_raw)
                if not ocr_on:
                    note = "clipboard image OCR disabled by policy (PDPA default)"
                    part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []),
                                       False, note)
                    return DlpEvent(Channel.ENDPOINT, "endpoint-agent", r["type"], r["ts"], r.get("user"),
                                    r.get("groups", []), r["host"], dest, [dest], None, [part],
                                    Visibility.UNINSPECTABLE, int(r.get("size", 0)), r.get("id"),
                                    {"os": os_name, "app": r.get("app"), "url": r.get("url"),
                                     "device_group": r.get("device_group"), **_agent_ctx(r)})
                got = _server_extract({**r, "dst_path": r.get("file") or r.get("dst_path") or "clipboard.png"})
                if got.text:
                    text = got.text
                elif got.reason:
                    part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []),
                                       False, got.reason)
                    vis = (Visibility.UNINSPECTABLE if "limit" in (got.reason or "").lower()
                           else Visibility.METADATA_ONLY)
                    return DlpEvent(Channel.ENDPOINT, "endpoint-agent", r["type"], r["ts"], r.get("user"),
                                    r.get("groups", []), r["host"], dest, [dest], None, [part], vis,
                                    int(r.get("size", 0)), r.get("id"),
                                    {"os": os_name, "app": r.get("app"), "url": r.get("url"),
                                     "device_group": r.get("device_group"), "ocr_method": got.reason, **_agent_ctx(r)})
            if r.get("encrypted"):
                part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []), False,
                                   "file is encrypted")
                vis = Visibility.UNINSPECTABLE
            elif text is not None:
                part = ContentPart(name, text, r.get("size", len(text)), r.get("sha256"), (r.get("labels") or []))
                vis = Visibility.CONTENT
            else:
                part = ContentPart(name, None, r.get("size", 0), r.get("sha256"), (r.get("labels") or []), False,
                                   r.get("content_note") or "metadata only")
                vis = Visibility.METADATA_ONLY
            attrs = {"os": os_name, "app": r.get("app"), "url": r.get("url"), "device_group": r.get("device_group"),
                     **_agent_ctx(r)}
            if r["type"] == "log_sensitive_data":
                attrs.update({"log_path": r.get("log_path"), "log_line": r.get("log_line"),
                              "match_kind": r.get("match_kind")})
            return DlpEvent(Channel.ENDPOINT, "endpoint-agent", r["type"], r["ts"], r.get("user"),
                            r.get("groups", []), r["host"], dest, [dest], None, [part], vis, int(r.get("size", 0)),
                            r.get("id"), attrs)
        raise ValueError(f"unknown endpoint event type {r.get('type')!r}")
