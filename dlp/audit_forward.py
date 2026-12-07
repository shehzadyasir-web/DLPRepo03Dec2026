"""PCI DSS 10.3.3 audit forwarding — delegates to multi-destination SIEM forwarder."""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .siem.forwarder import SiemForwarder


class AuditForwarder:
    """Backward-compatible wrapper around SiemForwarder."""

    def __init__(self, siem: "SiemForwarder"):
        self._siem = siem

    @classmethod
    def from_env(cls, db=None, data_dir=None) -> "AuditForwarder":
        from .siem.forwarder import SiemForwarder

        return cls(SiemForwarder.from_env(db, data_dir))

    @property
    def stats(self) -> dict:
        return self._siem.stats

    @property
    def enabled(self) -> bool:
        return self._siem.enabled

    def healthy(self, max_age_s: int = 300, *, now=None) -> bool:
        return self._siem.healthy(max_age_s, now=now)

    def status(self) -> dict:
        return self._siem.status()

    def forward(self, entry: dict) -> None:
        self._siem.emit_audit(entry)

    def flush(self, timeout: float = 3.0) -> None:
        self._siem.flush(timeout)

    def close(self, timeout: float = 2.0) -> None:
        self._siem.close(timeout)