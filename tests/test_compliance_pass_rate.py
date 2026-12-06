"""Overview and compliance tab share one pass-rate calculation."""

from conftest import auth as H


def test_demo_compliance_after_load_fixtures(client):
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    pci = client.get("/api/compliance/pci", headers=H("aud")).json
    pdpa = client.get("/api/compliance/pdpa", headers=H("aud")).json
    assert pci["summary"].get("FAIL", 0) == 0
    pdpa_by = {c["reference"]: c for c in pdpa["controls"]}
    assert pdpa_by["PDPA s.44A"]["status"] == "PASS"


def test_pci_pass_rate_stable_within_same_reference_time(app):
    pci = app.config["PCI"]
    import datetime as dt

    at = dt.datetime(2026, 12, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
    a = pci.report(None, at=at)
    b = pci.report(None, at=at)
    assert a["pass_rate_pct"] == b["pass_rate_pct"]
    assert a["summary"] == b["summary"]