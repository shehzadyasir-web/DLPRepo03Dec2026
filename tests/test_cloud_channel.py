"""Cloud channel (SaaS + cloud storage): end-to-end through the service on PostgreSQL and SQLite.

Covers: prohibited and allowed transfers, sanctioned vs unsanctioned locations, public links / public buckets,
mass download, uninspectable content, false positives, exceptions (scope + expiry), duplicates, connector
outage with durable buffering, simulated remediation wording, enforce mode, and access scoping.
"""
import json

import pytest

from dlp.connectors.cloud import CLOUD_PROVIDERS, CloudConnector
from dlp.models import Action, Channel
from dlp.policy import Engine, Policy

from conftest import POLICY, ROOT

FX = ROOT / "fixtures"
CARD = "4111 1111 1111 1111"


def lines(ids):
    return "\n".join(l for l in (FX / "cloud_events.jsonl").read_text().splitlines() if json.loads(l)["id"] in ids)


def rules_of(res):
    return {d["native_id"]: sorted(d["rules"]) for d in res["decisions"]}


def ev(**kw):
    base = {"id": kw.pop("id", "T-1"), "ts": "2026-11-20T12:00:00Z", "user": "bob@acme.example"}
    base.update(kw)
    return json.dumps(base)


def test_full_cloud_corpus(svc, P):
    exp = json.loads((FX / "expectations.json").read_text())
    res = svc.ingest(Channel.CLOUD, (FX / "cloud_events.jsonl").read_text(), P("svc"))
    got = rules_of(res)
    want = {k: v["rules"] for k, v in exp.items() if k.startswith("C-")}
    assert got == want
    assert len(res["incidents"]) == sum(1 for v in want.values() if v) == 11
    assert res["duplicates"] == 1                                         # C-001 delivered twice


def test_sanctioned_vs_unsanctioned_locations(svc, P):
    r = rules_of(svc.ingest(Channel.CLOUD, "\n".join([
        ev(id="S-1", source="m365", operation="upload", tenant="acme.sharepoint.com", file={"name": "a", "content": CARD}),
        ev(id="S-2", source="m365", operation="upload", tenant="contoso.sharepoint.com", file={"name": "a", "content": CARD}),
        ev(id="S-3", source="s3", operation="object_created", bucket="acme-data", public=False,
           object={"name": "a", "content": CARD}),
        ev(id="S-4", source="s3", operation="object_created", bucket="evil-acme-data", public=False,
           object={"name": "a", "content": CARD}),                       # glob must not match a lookalike prefix
        ev(id="S-5", source="azure_blob", operation="object_created", bucket="acmestore/finance", public=True,
           object={"name": "a", "content": CARD}),                       # sanctioned account but PUBLIC -> external
    ]), P("svc")))
    # sanctioned != CDE: PAN stored anywhere outside org.cde_locations also raises R-PCI-020 (PCI DSS 12.10.7)
    assert r == {"S-1": ["R-PCI-020"], "S-2": ["R-CLOUD-017", "R-PCI-001", "R-PCI-020"], "S-3": ["R-PCI-020"],
                 "S-4": ["R-PCI-001", "R-PCI-020"], "S-5": ["R-PCI-001", "R-PCI-020"]}


def test_share_scopes(svc, P):
    r = rules_of(svc.ingest(Channel.CLOUD, "\n".join([
        ev(id="H-1", source="box", operation="share", tenant="acme.box.com", file={"name": "x", "content": "hello"},
           share={"scope": "anyone"}),
        ev(id="H-2", source="box", operation="share", tenant="acme.box.com", file={"name": "x", "content": CARD},
           share={"scope": "users", "recipients": ["frank@acme.example", "x@corp.acme.example"]}),
        ev(id="H-3", source="box", operation="share", tenant="acme.box.com", file={"name": "x", "content": CARD},
           share={"scope": "users", "recipients": ["frank@acme.example", "spy@gmail.example"]}),
    ]), P("svc")))
    assert r == {"H-1": ["R-CLOUD-014"], "H-2": [], "H-3": ["R-PCI-001"]}   # one external recipient is enough


def test_exception_scope_and_expiry(svc, P):
    share = dict(source="box", operation="share", tenant="acme.box.com", share={"scope": "anyone"},
                 file={"name": "b", "content": "brochure"})
    r = rules_of(svc.ingest(Channel.CLOUD, "\n".join([
        ev(id="X-1", user="erin@acme.example", **share),                            # sales, in window -> suppressed
        ev(id="X-2", user="bob@acme.example", **share),                             # not sales
        json.dumps({**json.loads(ev(id="X-3", user="erin@acme.example", **share)), "ts": "2026-12-21T00:00:00Z"}),
        ev(id="X-4", user="erin@acme.example", **{**share, "file": {"name": "c", "content": CARD}}),
    ]), P("svc")))
    assert r["X-1"] == [] and r["X-2"] == ["R-CLOUD-014"] and r["X-3"] == ["R-CLOUD-014"]
    assert r["X-4"] == ["R-PCI-001"]                       # exception covers the link rule only, never the data rule


def test_mass_download_threshold_and_device(svc, P):
    dl = dict(source="gworkspace", operation="download", tenant="drive:acme.example")
    r = rules_of(svc.ingest(Channel.CLOUD, "\n".join([
        ev(id="M-1", managed_device=False, bytes=500_000_001, file_count=10, **dl),
        ev(id="M-2", managed_device=False, bytes=500_000_000, file_count=10, **dl),    # boundary: not greater
        ev(id="M-3", managed_device=True, bytes=9_000_000_000, file_count=10, **dl),
    ]), P("svc")))
    assert r == {"M-1": ["R-CLOUD-016"], "M-2": [], "M-3": []}


def test_storage_exposure_and_uninspectable(svc, P):
    res = svc.ingest(Channel.CLOUD, "\n".join([
        ev(id="E-1", source="gcs", operation="exposure_change", bucket="acme-x", public=True,
           change={"setting": "allUsers", "from": None, "to": "roles/storage.objectViewer"}),
        ev(id="E-2", source="gcs", operation="exposure_change", bucket="acme-x", public=False,
           change={"setting": "publicAccessPrevention", "from": "inherited", "to": "enforced"}),
        ev(id="E-3", source="oss", operation="object_scan", bucket="acme-cdn", public=False,
           object={"name": "z.7z", "size": 10, "encrypted": True}),                     # private sanctioned
    ]), P("svc"))
    assert rules_of(res) == {"E-1": ["R-CLOUD-015"], "E-2": [], "E-3": []}
    inc = svc.store.get(res["incidents"][0])
    assert inc["destination"] == "public" and inc["channel"] == "cloud"
    a = inc["summary"]["attributes"]
    assert a["provider"] == "gcs" and a["bucket"] == "gs://acme-x" and a["public"] is True
    assert a["change"]["setting"] == "allUsers"
    assert "re-apply the bucket's public-access block" in inc["summary"]["enforcement"]


def test_remediation_wording_and_enforce_mode(svc, P):
    v = svc.propose_channel_mode(Channel.CLOUD, "enforce", P("paul"), "CHG-7000 cloud enforcement")
    t = svc.test_version(v, P("paul"))
    assert t["passed"] and t["by_channel"]["cloud"].get("block", 0) > 0
    svc.approve(v, P("priya"))
    res = svc.ingest(Channel.CLOUD, lines({"C-004", "C-013", "C-007"}), P("svc"))
    acts = {d["native_id"]: d["effective_action"] for d in res["decisions"]}
    assert acts == {"C-004": "block", "C-013": "quarantine", "C-007": "alert"}
    detail = {svc.store.get(i)["summary"]["enforcement"] for i in res["incidents"]}
    assert any("revoke the sharing link" in d for d in detail)
    assert any("move the object to the quarantine bucket" in d for d in detail)
    assert all(d.startswith("[SIMULATED]") for d in detail)


def test_duplicate_and_outage_buffer(svc, P):
    b = lines({"C-009", "C-010"})
    assert len(svc.ingest(Channel.CLOUD, b, P("svc"))["incidents"]) == 2
    assert svc.ingest(Channel.CLOUD, b, P("svc"))["duplicates"] == 2
    svc.set_connector_available(Channel.CLOUD, False, P("sam"), "Graph API throttled")
    out = svc.ingest(Channel.CLOUD, lines({"C-012", "C-013"}), P("svc"))
    assert out["status"] == "buffered" and out["buffered"] == 2
    assert svc.store.buffer_depth() == {"cloud": 1}
    raw = svc.store.db.execute("SELECT payload_enc FROM ingest_buffer")[0]["payload_enc"]
    assert "falcon" not in raw.lower() and raw.startswith("gAAAA")                 # buffered payload encrypted
    assert svc.set_connector_available(Channel.CLOUD, True, P("sam"))["replayed"] == {"batches": 1, "incidents": 2}
    assert svc.store.buffer_depth() == {}


def test_bad_records_rejected():
    c = CloudConnector()
    for bad in ({"id": "1", "ts": "2026-11-20T00:00:00Z", "source": "dropbox", "operation": "upload"},
                {"id": "1", "ts": "2026-11-20T00:00:00Z", "source": "m365", "operation": "teleport"},
                {"id": "1", "ts": "2026-11-20T00:00:00Z", "source": "s3", "operation": "delete", "bucket": "b"}):
        with pytest.raises(ValueError):
            c.ingest(json.dumps(bad))


def test_provider_matrix_complete():
    assert len(CLOUD_PROVIDERS) == 8
    for name, m in CLOUD_PROVIDERS.items():
        assert set(m) == {"observe", "inspect", "remediate", "integration", "permissions"}, name
        assert all(v.strip() for v in m.values()), name


def test_cloud_in_reports_scoping_and_api(client, H):
    assert client.post("/api/dev/load-fixtures", headers=H("sam")).status_code == 200
    r = client.get("/api/reports/summary?from=2026-11-20&to=2026-11-20&channel=cloud", headers=H("ana")).json
    assert r["channels"] == ["cloud"] and r["totals"]["incidents"] == 11
    assert r["visibility"]["cloud"]["uninspectable"] == 1
    assert {"R-CLOUD-014", "R-CLOUD-015", "R-CLOUD-016", "R-CLOUD-017", "R-CLOUD-018"} <= {x["rule"] for x in r["top_rules"]}
    # an email-only analyst can't see cloud incidents, even by asking
    scoped = client.get("/api/reports/summary?from=2026-11-20&to=2026-11-20&channel=cloud", headers=H("eli")).json
    assert scoped["channels"] == [] and scoped["totals"]["incidents"] == 0
    cloud_ids = [i["id"] for i in client.get("/api/incidents?channel=cloud", headers=H("ana")).json["items"]]
    assert len(cloud_ids) == 11
    assert client.get(f"/api/incidents/{cloud_ids[0]}", headers=H("eli")).status_code == 404
    cov = client.get("/api/coverage", headers=H("ana")).json
    assert "providers" in cov["cloud"] and len(cov["cloud"]["providers"]) == 8


def test_engine_respects_sanctioned_glob_without_overmatching():
    pol = Policy.from_file(POLICY)
    for loc, internal in (("saas:acme.sharepoint.com", True), ("saas:acme.sharepoint.com.evil.example", False),
                          ("s3://acme-x", True), ("s3://notacme-x", False), ("anyone", False), ("public", False),
                          ("device:unmanaged", False), ("bob@acme.example", True), ("bob@acme.example.evil", False)):
        assert pol.org.is_internal(loc) is internal, loc
