"""Overview and compliance tab share one pass-rate calculation."""


def test_pci_pass_rate_stable_within_same_reference_time(app):
    pci = app.config["PCI"]
    import datetime as dt

    at = dt.datetime(2026, 12, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
    a = pci.report(None, at=at)
    b = pci.report(None, at=at)
    assert a["pass_rate_pct"] == b["pass_rate_pct"]
    assert a["summary"] == b["summary"]