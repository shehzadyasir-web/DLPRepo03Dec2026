"""Connector interface.

A connector has three responsibilities, each mapped to a production integration:

  ingest(raw)   -> list[DlpEvent]   normalize native telemetry
  enforce(dec)  -> EnforcementResult apply the decision at the enforcement point
  health()      -> HealthStatus      report availability / coverage gaps

The prototype ships only *simulated* enforcement: `enforce` records what
would have happened and never calls an external system.
"""
from __future__ import annotations

import datetime as dt
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from ..models import Action, Channel, Decision, DlpEvent


class ConnectorUnavailable(RuntimeError):
    pass


@dataclass
class HealthStatus:
    connector: str
    channel: Channel
    available: bool
    last_event_at: str | None = None
    detail: str = ""
    simulated: bool = True


@dataclass
class EnforcementResult:
    connector: str
    requested: Action
    applied: Action
    simulated: bool = True
    detail: str = ""
    at: str = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc).isoformat())


class Connector(ABC):
    id: str = "base"
    channel: Channel
    #: What this connector can observe / inspect / block — feeds the coverage matrix.
    capabilities: dict[str, Any] = {}

    def __init__(self) -> None:
        self.available = True
        self.last_event_at: str | None = None
        self.unavailable_reason = ""

    # simulation hooks used by tests and the demo
    def set_available(self, ok: bool, reason: str = "") -> None:
        self.available, self.unavailable_reason = ok, reason

    def _check(self) -> None:
        if not self.available:
            raise ConnectorUnavailable(f"{self.id}: {self.unavailable_reason or 'unavailable'}")

    def ingest(self, raw: Any) -> list[DlpEvent]:
        self._check()
        events = self._normalize(raw)
        if events:
            self.last_event_at = events[-1].timestamp
        return events

    @abstractmethod
    def _normalize(self, raw: Any) -> list[DlpEvent]:
        ...

    def enforce(self, decision: Decision) -> EnforcementResult:
        """SIMULATED. Production: call the gateway / agent API here."""
        if decision.effective_action == Action.ENCRYPT:
            from ..egress_encrypt import encrypt_bytes, encryption_key
            parts = decision.event.parts or []
            total = sum(len((p.text or "").encode()) for p in parts if p.text)
            if encryption_key() and total > 0:
                try:
                    blob = "\n".join(p.text for p in parts if p.text).encode()
                    enc, meta = encrypt_bytes(blob, aad=decision.event.native_id or "")
                    note = f"applied encrypt: {meta['alg']} ({meta['bytes_in']} -> {meta['bytes_out']} bytes)"
                    return EnforcementResult(self.id, decision.action, Action.ENCRYPT, True, note)
                except ValueError:
                    pass
            return EnforcementResult(self.id, decision.action, Action.ENCRYPT, True,
                                     "[SIMULATED] encrypt would apply (set DLP_EGRESS_ENCRYPT_KEY)")
        return EnforcementResult(self.id, decision.action, decision.effective_action, True,
                                 f"[SIMULATED] {self.id} would apply '{decision.effective_action.value}'")

    def health(self) -> HealthStatus:
        return HealthStatus(self.id, self.channel, self.available, self.last_event_at,
                            "" if self.available else self.unavailable_reason)
