import csv
from io import StringIO

from conftest import auth
from dlp.rbac import Principal, token_hash


def test_pdpa_breach_notify_uses_configured_notifier(client):
    client.post("/api/dev/load-fixtures", headers=auth("sam"))
    report = client.get("/api/compliance/pdpa", headers=auth("aud")).json
    breach = next(c for c in report["controls"] if c["reference"] == "PDPA s.44A")
    assert breach["status"] == "PASS"
    assert "webhook" in breach["application_evidence"].lower()


def test_pdpa_evidence_scoped_and_export_audited(app, client):
    directory = app.config["DIRECTORY"]
    directory._by_hash[token_hash("tok-malaysia")] = Principal("malaysia", ["auditor"], ["endpoint"])
    path = "/api/compliance/pdpa"
    for endpoint in (path, path + ".csv"):
        assert client.get(endpoint).status_code == 401
        assert client.get(endpoint, headers=auth("ana")).status_code == 403

    response = client.get(path, headers=auth("malaysia"))
    assert response.status_code == 200
    report = response.json
    assert "Personal Data Protection Act" in report["framework"]
    assert report["policy_state"] == "current"
    refs = {c["reference"] for c in report["controls"]}
    assert "PDPA s.44A" in refs and "PDPA s.40" in refs
    assert "MyKad" in next(c["application_evidence"] for c in report["controls"] if c["reference"] == "PDPA s.40")

    export = client.get(path + ".csv", headers=auth("malaysia"))
    assert export.status_code == 200
    rows = list(csv.DictReader(StringIO(export.text)))
    assert {row["reference"] for row in rows} == refs
    audits = client.get("/api/audit?action=report.export", headers=auth("aud")).json["entries"]
    assert audits[0]["target"] == "pdpa-evidence.csv"