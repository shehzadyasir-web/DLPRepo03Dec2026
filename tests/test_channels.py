"""Per-channel end-to-end tests through the service (connector -> shared policy -> incident store).

For each channel: prohibited transfer, allowed transfer, false-positive probe, exception,
duplicate event, unavailable connector (buffer + replay), plus channel-specific coverage cases.
Runs on SQLite and PostgreSQL.
"""
import io
import json
import zipfile
from email.message import EmailMessage

from dlp.connectors.email import ExtractionBudget, extract_parts
from dlp.fixtures import load_email_batch
from dlp.models import Channel

from conftest import ROOT

FX = ROOT / "fixtures"


def lines(path, ids):
    out = [l for l in (FX / path).read_text().splitlines() if json.loads(l)["id"] in ids]
    return "\n".join(out)


def emails(ids):
    return [m for m in load_email_batch(FX) if m["envelope"]["message_id"] in ids]


def rules_of(res):
    return {d["native_id"]: sorted(d["rules"]) for d in res["decisions"]}


# ------------------------------------------------------------------ network
class TestNetwork:
    def test_prohibited_allowed_false_positive(self, svc, P):
        res = svc.ingest(Channel.NETWORK, lines("network_events.jsonl", {"N-001", "N-003", "N-004", "N-011"}), P("svc"))
        r = rules_of(res)
        assert r["N-001"] == ["R-PCI-001"]
        assert r["N-003"] == [] and r["N-004"] == [] and r["N-011"] == []
        assert len(res["incidents"]) == 1

    def test_uninspectable_tls_and_quic_reported(self, svc, P):
        res = svc.ingest(Channel.NETWORK, lines("network_events.jsonl", {"N-005", "N-006", "N-007"}), P("svc"))
        r = rules_of(res)
        assert r["N-005"] == ["R-NET-007"] and r["N-007"] == ["R-NET-007"] and r["N-006"] == []
        inc = svc.store.get(res["incidents"][0])
        assert inc["visibility"] == "uninspectable"
        assert any("TLS not decrypted" in n for n in inc["notes"])

    def test_metadata_volume_and_dns(self, svc, P):
        r = rules_of(svc.ingest(Channel.NETWORK, lines("network_events.jsonl", {"N-008", "N-009", "N-010"}), P("svc")))
        assert r == {"N-008": ["R-NET-008"], "N-009": [], "N-010": ["R-NET-009"]}

    def test_duplicate_delivery_collapses(self, svc, P):
        batch = lines("network_events.jsonl", {"N-001"})      # fixture already holds N-001 twice (shipper retry)
        assert batch.count("N-001") == 2
        first = svc.ingest(Channel.NETWORK, batch, P("svc"))
        assert len(first["incidents"]) == 1 and first["duplicates"] == 1
        again = svc.ingest(Channel.NETWORK, batch, P("svc"))   # whole batch replayed
        assert again["incidents"] == [] and again["duplicates"] == 2
        assert svc.store.get(first["incidents"][0])["duplicate_deliveries"] == 3
        assert len(svc.store.list_incidents()["items"]) == 1

    def test_unavailable_connector_buffers_and_replays(self, svc, P):
        svc.set_connector_available(Channel.NETWORK, False, P("sam"), "proxy log shipper down")
        res = svc.ingest(Channel.NETWORK, lines("network_events.jsonl", {"N-001"}), P("svc"))
        assert res["status"] == "buffered"
        gaps = svc.store.gaps()
        assert gaps[0]["connector"] == "network-telemetry" and gaps[0]["resolved_at"] is None
        assert svc.store.list_incidents()["items"] == []
        out = svc.set_connector_available(Channel.NETWORK, True, P("sam"))
        assert out["replayed"]["incidents"] == 1
        assert svc.store.gaps()[0]["resolved_at"] is not None


# ------------------------------------------------------------------ email
class TestEmail:
    def test_prohibited_allowed_false_positive(self, svc, P):
        r = rules_of(svc.ingest(Channel.EMAIL, emails({"E-001", "E-004", "E-008"}), P("svc")))
        assert r == {"E-001": ["R-PCI-001", "R-PCI-021"], "E-004": [], "E-008": []}

    def test_exception_applies_only_within_scope(self, svc, P):
        res = svc.ingest(Channel.EMAIL, emails({"E-002", "E-003"}), P("svc"))
        r = rules_of(res)
        assert r["E-002"] == [] and r["E-003"] == ["R-FIN-004"]
        ex = next(d for d in res["decisions"] if d["native_id"] == "E-002")
        assert any("EX-001" in n for n in ex["notes"])

    def test_archives_encrypted_and_unsupported(self, svc, P):
        r = rules_of(svc.ingest(Channel.EMAIL, emails({"E-005", "E-006", "E-007", "E-011"}), P("svc")))
        assert r["E-005"] == ["R-EMAIL-010"]          # password-protected member
        assert r["E-006"] == ["R-FIN-004"]            # EDM hit two zip levels deep
        assert r["E-007"] == ["R-CONF-006"]           # MIP label + DOCX text
        assert r["E-011"] == ["R-EMAIL-010"]          # PDF unsupported -> reported

    def test_bcc_from_envelope(self, svc, P):
        assert rules_of(svc.ingest(Channel.EMAIL, emails({"E-009"}), P("svc"))) == {"E-009": ["R-CRED-005"]}

    def test_duplicate_and_unavailable(self, svc, P):
        m = emails({"E-001"})
        assert len(svc.ingest(Channel.EMAIL, m + m, P("svc"))["incidents"]) == 1
        svc.set_connector_available(Channel.EMAIL, False, P("sam"), "gateway API 503")
        assert svc.ingest(Channel.EMAIL, emails({"E-003"}), P("svc"))["status"] == "buffered"
        assert svc.set_connector_available(Channel.EMAIL, True, P("sam"))["replayed"]["incidents"] == 1

    def test_zip_bomb_and_depth_limits(self):
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("zeros.txt", b"0" * 5_000_000)
        parts = extract_parts("bomb.zip", bomb.getvalue(), [])
        assert any(not p.inspectable and "compression ratio" in p.reason for p in parts)
        data = b"4111 1111 1111 1111"
        for i in range(5):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(f"l{i}.zip" if i else "card.txt", data)
            data = buf.getvalue()
        parts = extract_parts("deep.zip", data, [])
        assert any(not p.inspectable and "nesting" in p.reason for p in parts)
        # docx/xlsx/pptx are zip files too; the Office path used to inflate with no ratio or size cap
        doc = io.BytesIO()
        with zipfile.ZipFile(doc, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", b"0" * 5_000_000)
        parts = extract_parts("bomb.docx", doc.getvalue(), [])
        assert any(not p.inspectable and "compression ratio" in (p.reason or "") for p in parts)
        assert all((p.text or "") == "" or len(p.text) < 1000 for p in parts)

    def test_zip_member_budget_stops_enumeration(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for i in range(250):
                z.writestr(f"m{i}.txt", b"4111 1111 1111 1111")
        budget = ExtractionBudget()
        parts = extract_parts("many.zip", buf.getvalue(), [], budget=budget)
        assert budget.members <= 201
        assert len([p for p in parts if p.name.endswith(".txt")]) < 250

    def test_smime_body_reported(self, svc, P):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = "bob@acme.example", "x@outside.example", "enc"
        msg.set_content(b"opaque", maintype="application", subtype="pkcs7-mime")
        res = svc.ingest(Channel.EMAIL, [{"envelope": {"message_id": "SMIME-1", "ts": "2026-11-20T12:00:00Z",
                                                       "sender": "bob@acme.example",
                                                       "recipients": ["x@outside.example"]},
                                          "message": bytes(msg)}], P("svc"))
        assert rules_of(res) == {"SMIME-1": ["R-EMAIL-010"]}

    def test_truncated_message_is_not_treated_as_fully_inspected(self, svc, P):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = "bob@acme.example", "x@outside.example", "notes"
        msg.set_content("meeting notes only")
        res = svc.ingest(Channel.EMAIL, [{"envelope": {"message_id": "TRUNC-1", "ts": "2026-11-20T12:00:00Z",
                                                       "sender": "bob@acme.example",
                                                       "recipients": ["x@outside.example"], "truncated": True},
                                          "message": bytes(msg)}], P("svc"))
        assert rules_of(res) == {"TRUNC-1": ["R-EMAIL-010"]}
        inc = svc.store.get(res["incidents"][0])
        assert inc["visibility"] == "uninspectable"


# ------------------------------------------------------------------ endpoint
EP = "endpoint_events.jsonl"


class TestEndpoint:
    def test_device_allowlist(self, svc, P):
        r = rules_of(svc.ingest(Channel.ENDPOINT, lines(EP, {"D-001", "D-002", "D-003"}), P("svc")))
        assert r == {"D-001": [], "D-002": ["R-EP-011"], "D-003": ["R-EP-011"]}

    def test_copy_prohibited_allowed_false_positive(self, svc, P):
        r = rules_of(svc.ingest(Channel.ENDPOINT, lines(EP, {"D-003", "D-004", "D-005", "D-013"}), P("svc")))
        assert r["D-004"] == ["R-PCI-001", "R-PCI-020"] and r["D-005"] == [] and r["D-013"] == []

    def test_metadata_only_labels_fingerprints_encrypted(self, svc, P):
        r = rules_of(svc.ingest(Channel.ENDPOINT, lines(EP, {"D-003", "D-006", "D-009", "D-010", "D-012"}), P("svc")))
        assert r["D-006"] == ["R-EP-012"] and r["D-009"] == ["R-EP-013"]
        assert r["D-010"] == ["R-CONF-006"] and r["D-012"] == ["R-CONF-006"]

    def test_os_coverage_gap_linux_mtp(self, svc, P):
        res = svc.ingest(Channel.ENDPOINT, lines(EP, {"D-007", "D-008"}), P("svc"))
        assert rules_of(res)["D-008"] == ["R-EP-012"]      # card content NOT seen: agent can't read MTP on Linux
        inc = svc.store.get(res["incidents"][-1])
        assert inc["summary"]["parts"][0]["inspectable"] is False
        assert "mtp_phone on linux" in inc["summary"]["parts"][0]["reason"]

    def test_duplicate_and_unavailable(self, svc, P):
        b = lines(EP, {"D-003", "D-004"})                     # D-004 appears twice (agent re-send)
        first = svc.ingest(Channel.ENDPOINT, b, P("svc"))
        assert len(first["incidents"]) == 2 and first["duplicates"] == 1
        assert svc.ingest(Channel.ENDPOINT, b, P("svc"))["duplicates"] == 3
        svc.set_connector_available(Channel.ENDPOINT, False, P("sam"), "agent heartbeat lost")
        assert svc.ingest(Channel.ENDPOINT, lines(EP, {"D-006"}), P("svc"))["status"] == "buffered"
        assert svc.set_connector_available(Channel.ENDPOINT, True, P("sam"))["replayed"]["incidents"] == 1


def test_full_corpus_matches_expectations(svc):
    pol, _ = svc.policy_service.current()
    result = svc.dry_run(pol)
    assert result["passed"], result["failures"]
    n = len(__import__("json").loads((FX / "expectations.json").read_text()))
    assert result["expectations"] == n >= 52                  # all four channels
