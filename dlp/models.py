"""Normalized data model shared by every channel.

Every connector converts its native telemetry into a `DlpEvent`. The policy
engine only ever sees `DlpEvent`s, which is what lets one policy govern the
network, email and endpoint channels.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Channel(str, Enum):
    NETWORK = "network"
    EMAIL = "email"
    ENDPOINT = "endpoint"
    CLOUD = "cloud"        # SaaS apps (M365, Google Workspace, Box, Slack) + cloud storage (S3, Blob, GCS, OSS)


class Action(str, Enum):
    """Ordered from least to most restrictive."""
    ALLOW = "allow"
    ALERT = "alert"                  # audit: allow and record
    WARN = "warn"                    # user is warned and may continue (recorded)
    JUSTIFY = "justify"              # user must type a business justification to continue
    BLOCK_OVERRIDE = "block_override"  # blocked unless the user enters an IT-issued override code
    QUARANTINE = "quarantine"
    ENCRYPT = "encrypt"              # re-wrap payload before egress (AES-256-GCM)
    BLOCK = "block"                  # blocked, no override

    @property
    def rank(self) -> int:
        return ["allow", "alert", "warn", "justify", "encrypt", "block_override", "quarantine", "block"].index(self.value)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class Visibility(str, Enum):
    """How much of the transfer the telemetry source could actually see."""
    CONTENT = "content"          # payload inspected
    METADATA_ONLY = "metadata"   # who/where/how much, but no payload
    UNINSPECTABLE = "uninspectable"  # payload present but could not be read (TLS w/o inspection, encrypted archive)


@dataclass
class ContentPart:
    """One inspectable unit: a message body, an attachment, a file, an archive member."""
    name: str
    text: str | None = None            # extracted text, None if not extractable
    size: int = 0
    sha256: str | None = None
    labels: list[str] = field(default_factory=list)   # classification labels (e.g. MIP/Titus)
    inspectable: bool = True
    reason: str | None = None          # why not inspectable


@dataclass
class DlpEvent:
    channel: Channel
    source: str                        # connector id, e.g. "proxy", "mail-gateway", "edr-agent"
    event_type: str                    # e.g. "http_upload", "outbound_mail", "usb_mount", "file_copy"
    timestamp: str                     # ISO-8601 UTC
    user: str | None = None
    groups: list[str] = field(default_factory=list)
    host: str | None = None
    destination: str | None = None     # domain, recipient domain, or device id
    destinations: list[str] = field(default_factory=list)  # e.g. all recipients
    device: dict[str, Any] | None = None
    parts: list[ContentPart] = field(default_factory=list)
    visibility: Visibility = Visibility.CONTENT
    bytes_out: int = 0
    native_id: str | None = None       # id from the source system, used for de-duplication
    attributes: dict[str, Any] = field(default_factory=dict)
    synthetic: bool = True

    def dedup_key(self) -> str:
        """Stable key: same native event re-delivered => same key.

        If the source provides a native id we trust it; otherwise we hash the
        material facts so replays of identical telemetry collapse.
        """
        if self.native_id:
            basis = f"{self.channel.value}|{self.source}|{self.native_id}"
        else:
            basis = json.dumps({
                "c": self.channel.value, "s": self.source, "t": self.event_type,
                "ts": self.timestamp, "u": self.user, "d": self.destination,
                "p": [p.sha256 or hashlib.sha256((p.text or "").encode()).hexdigest() for p in self.parts],
            }, sort_keys=True)
        return hashlib.sha256(basis.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["channel"] = self.channel.value
        d["visibility"] = self.visibility.value
        return d


@dataclass
class Finding:
    detector: str
    part: str
    count: int
    samples: list[str]          # raw matches; stored encrypted, shown redacted (SAD: never stored)
    confidence: str = "high"
    data_class: str | None = None   # "pan" | "sad" | None - PCI DSS handling class


@dataclass
class Decision:
    event: DlpEvent
    matched_rules: list[dict[str, Any]]
    findings: list[Finding]
    action: Action                     # action the policy wants
    effective_action: Action           # action actually applied given mode
    mode: str                          # "monitor" | "enforce"
    severity: Severity | None
    exceptions_applied: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    policy_version: int | None = None
    simulated: bool = True             # prototype never touches real enforcement points
    suppressed: list[dict[str, str]] = field(default_factory=list)   # [{"exception": id, "rule": id}]
    compliance: list[str] = field(default_factory=list)   # requirement ids from matched rules
    checklist: list[str] = field(default_factory=list)    # mandatory response steps from matched rules
    pci: dict = field(default_factory=dict)               # PCI evidence settings of the evaluating policy
    evidence: dict = field(default_factory=dict)          # evidence settings (full-content capture) of that policy
    channel_settings: Any = None                          # ChannelSettings for shadow/screenshot flags

    @property
    def is_incident(self) -> bool:
        return bool(self.matched_rules)
