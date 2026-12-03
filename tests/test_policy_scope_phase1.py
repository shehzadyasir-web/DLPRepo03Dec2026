"""Phase 1 contextual policy scope fields."""
from __future__ import annotations

from dlp.models import Channel, DlpEvent, Visibility
from dlp.policy import OrgContext, Scope


def test_time_window_matches():
    sc = Scope(time_windows=[{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}])
    ev = DlpEvent(Channel.EMAIL, "test", "outbound_mail", "2026-12-03T10:30:00Z")
    ctx = OrgContext()
    assert sc.matches(ev, ctx, set())


def test_data_direction_filter():
    sc = Scope(data_directions=["outbound"])
    ev = DlpEvent(Channel.NETWORK, "proxy", "http_upload", "2026-12-03T10:30:00Z", attributes={"data_direction": "inbound"})
    ctx = OrgContext()
    assert not sc.matches(ev, ctx, set())
    ev.attributes["data_direction"] = "outbound"
    assert sc.matches(ev, ctx, set())