import csv
from io import StringIO

from conftest import auth
from dlp.rbac import Principal, token_hash


def test_rmit_evidence_is_scoped_and_export_is_audited(app, client):
    directory = app.config["DIRECTORY"]
    directory._by_hash[token_hash("tok-malaysia")] = Principal("malaysia", ["auditor"], ["endpoint"])
    path = "/api/compliance/rmit"
    for endpoint in (path, path + ".csv"):
        assert client.get(endpoint).status_code == 401
        assert client.get(endpoint, headers=auth("ana")).status_code == 403

    response = client.get(path, headers=auth("malaysia"))
    assert response.status_code == 200
    report = response.json
    assert report["edition"] == "2026-09-25"
    assert report["policy_state"] == "current"
    assert [c["channel"] for c in report["channels"]] == ["endpoint"]
    controls = {c["reference"]: c for c in report["controls"]}
    assert "endpoint (" in controls["Appendix 5 B.2"]["application_evidence"]
    assert "email (" not in controls["Appendix 5 B.2"]["application_evidence"]
    assert "enabled rules reference the MyKad detector" in controls["Appendix 5 B.4"]["application_evidence"]

    export = client.get(path + ".csv", headers=auth("malaysia"))
    assert export.status_code == 200
    assert "attachment;" in export.headers["Content-Disposition"]
    rows = list(csv.DictReader(StringIO(export.text)))
    assert {row["reference"] for row in rows} == controls.keys()
    b2 = next(row for row in rows if row["reference"] == "Appendix 5 B.2")
    assert b2["application_evidence"] == controls["Appendix 5 B.2"]["application_evidence"]
    audits = client.get("/api/audit?action=report.export", headers=auth("aud")).json["entries"]
    assert audits[0]["target"] == "bnm-rmit-evidence.csv"
    assert client.get("/api/compliance/pci", headers=auth("malaysia")).status_code == 200
