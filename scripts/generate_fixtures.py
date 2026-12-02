#!/usr/bin/env python3
"""Generate the deterministic SYNTHETIC fixture corpus for all three channels.

Every value here is fabricated: payment cards are published test numbers,
IBANs are the standard documentation examples, national IDs are invented,
the AWS key is AWS's own documentation example. Nothing is real data.

Writes:
  fixtures/network_events.jsonl
  fixtures/email/*.eml + manifest.json
  fixtures/endpoint_events.jsonl
  fixtures/identity/{ip_user_map,directory,scim}.json
  fixtures/edm/{customer_accounts,document_fingerprints}.json   (hashes only)
  fixtures/expectations.json                                      (expected rule ids per event)
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dlp.detectors import ExactMatchIndex  # noqa: E402

F = ROOT / "fixtures"
EXPECT: dict[str, dict] = {}


def expect(eid: str, rules: list[str], why: str) -> None:
    EXPECT[eid] = {"rules": sorted(rules), "why": why}


# ----------------------------------------------------------------------------- synthetic values
CARDS = ["4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005"]       # published test PANs
CARDS_BAD = ["4111 1111 1111 1112", "1234 5678 9012 3456"]                       # fail Luhn / no IIN
IBANS = ["GB82 WEST 1234 5698 7654 32", "DE89 3704 0044 0532 0130 00"]          # documentation examples
SSNS = ["219-09-9999", "078-05-1120", "123-45-6789"]
SSNS_BAD = ["987-65-4321", "000-12-3456", "666-01-2345"]
MYKAD = ["900101-14-5678", "850615-10-1234", "000229-08-4321"]
MYKAD_BAD = ["991399-14-1234"]                                                     # month 13
CNIC = ["35202-1234567-1", "61101-7654321-3"]
CUSTOMERS = [f"ACME-CUST-{100230 + i}" for i in range(40)]
FALCON_DOC = ("PROJECT FALCON - BOARD DECK (SYNTHETIC)\nSTRICTLY CONFIDENTIAL\n"
              "Proposed acquisition of Example Widgets Ltd. Valuation range 120-140m.\n").encode()
AWS = "AKIAIOSFODNN7EXAMPLE"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1n0tR3alSyNth3t1cK3yMat3r1aL\n-----END RSA PRIVATE KEY-----\n"

USERS = {
    "alice@acme.example": {"groups": ["finance"], "ip": "10.0.0.21"},
    "bob@acme.example": {"groups": ["engineering"], "ip": "10.0.0.23"},
    "carol@acme.example": {"groups": ["hr", "hr-payroll"], "ip": "10.0.0.31"},
    "dave@acme.example": {"groups": ["contractors"], "ip": "10.0.0.44"},
    "erin@acme.example": {"groups": ["sales"], "ip": "10.0.0.52"},
}
TS = "2026-11-20T{:02d}:{:02d}:00Z"


def ts(h: int, m: int) -> str:
    return TS.format(h, m)


# ----------------------------------------------------------------------------- identity + EDM
def write_identity_and_edm() -> None:
    (F / "identity").mkdir(parents=True, exist_ok=True)
    (F / "edm").mkdir(parents=True, exist_ok=True)
    ipmap = {u["ip"]: {"user": name, "groups": u["groups"]} for name, u in USERS.items()}
    (F / "identity/ip_user_map.json").write_text(json.dumps(ipmap, indent=2))
    (F / "identity/directory.json").write_text(json.dumps({n: {"groups": u["groups"]} for n, u in USERS.items()},
                                                           indent=2))
    resources = []
    for i, (name, u) in enumerate(USERS.items(), start=1):
        resources.append({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": f"user-{i}",
            "userName": name,
            "active": True,
            "emails": [{"value": name, "type": "work", "primary": True}],
            "groups": [{"display": g} for g in u["groups"]],
        })
    seen = []
    for name, u in USERS.items():
        for g in u["groups"]:
            if g not in seen:
                seen.append(g)
    for i, g in enumerate(seen, start=1):
        members = [{"value": n, "type": "User"} for n, u in USERS.items() if g in u["groups"]]
        resources.append({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "id": f"group-{i}",
            "displayName": g,
            "members": members,
        })
    (F / "identity/scim.json").write_text(json.dumps({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": len(resources),
        "Resources": resources,
        "note": "synthetic SCIM 2.0 dump of the same users as directory.json; not a live tenant export",
    }, indent=2))
    idx = ExactMatchIndex.build("customer_accounts", "synthetic-salt-rotate-me", CUSTOMERS)
    (F / "edm/customer_accounts.json").write_text(json.dumps(
        {"name": idx.name, "salt": idx.salt, "hashes": sorted(idx.hashes),
         "note": "salted SHA-256 of normalized SYNTHETIC customer account numbers; plaintext not shipped"}, indent=2))
    (F / "edm/document_fingerprints.json").write_text(json.dumps(
        {"sha256": [hashlib.sha256(FALCON_DOC).hexdigest()], "note": "falcon_board_deck.txt (synthetic)"}, indent=2))


# ----------------------------------------------------------------------------- network
def network() -> None:
    ev = []

    def proxy(i, h, m, user, host, body=None, *, tls=True, bytes_out=None, fname=None, method="POST", labels=None):
        u = USERS[user]
        rec = {"source": "proxy", "id": i, "ts": ts(h, m), "src_ip": u["ip"], "method": method,
               "url": f"https://{host}/upload", "host": host, "tls_inspected": tls, "category": "file-sharing",
               "bytes_out": bytes_out if bytes_out is not None else len((body or "").encode())}
        if body is not None and tls:
            rec["body"] = body
        if fname:
            rec["filename"] = fname
        if labels:
            rec["labels"] = labels
        ev.append(rec)

    proxy("N-001", 9, 1, "alice@acme.example", "files.personal-cloud.example",
          f"card list\n{CARDS[0]}\n{CARDS[1]}\n", fname="cards.txt")
    expect("N-001", ["R-PCI-001"], "card numbers uploaded to personal cloud")
    proxy("N-002", 9, 5, "bob@acme.example", "paste.example.net",
          f"aws_access_key_id={AWS}\npassword = 'Tr0ub4dor&3xK9q'\n", fname="config.env")
    expect("N-002", ["R-CRED-005"], "credentials to paste site; EX-002 expired so it does not apply")
    proxy("N-003", 9, 10, "carol@acme.example", "sharepoint.acme.example",
          "\n".join(SSNS * 2), fname="payroll.csv")
    expect("N-003", [], "internal destination - allowed")
    proxy("N-004", 9, 15, "erin@acme.example", "crm.vendor.example",
          f"Order {CARDS_BAD[0]} / ref {CARDS_BAD[1]} / emp {SSNS_BAD[0]} {SSNS_BAD[1]}\n"
          f"ISBN 978-3-16-148410-0, password=changeme, birthday {MYKAD_BAD[0]}\n", fname="notes.txt")
    expect("N-004", [], "FALSE-POSITIVE probe: Luhn-invalid numbers, invalid SSNs, placeholder password, bad date")
    proxy("N-005", 9, 20, "dave@acme.example", "upload.unknown-share.example", tls=False,
          bytes_out=25_000_000, fname="archive.7z")
    expect("N-005", ["R-NET-007"], "25 MB upload over TLS that is not decrypted: uninspectable")
    proxy("N-006", 9, 21, "dave@acme.example", "upload.unknown-share.example", tls=False, bytes_out=200_000)
    expect("N-006", [], "uninspectable but below 1 MB threshold")
    ev.append({"source": "firewall", "id": "N-007", "ts": ts(9, 25), "src_ip": USERS["dave@acme.example"]["ip"],
               "dst_ip": "203.0.113.50", "dst_port": 443, "proto": "udp", "bytes_out": 3_000_000, "action": "allow"})
    expect("N-007", ["R-NET-007"], "QUIC session: firewall sees it, proxy cannot inspect")
    ev.append({"source": "netflow", "id": "N-008", "ts": ts(9, 30), "src_ip": USERS["erin@acme.example"]["ip"],
               "dst_host": "backup.random-host.example", "dst_port": 22, "bytes_out": 120_000_000, "duration_s": 900})
    expect("N-008", ["R-NET-008"], "120 MB to unapproved host (metadata only)")
    ev.append({"source": "netflow", "id": "N-009", "ts": ts(9, 31), "src_ip": USERS["alice@acme.example"]["ip"],
               "dst_host": "partnerbank.example", "dst_port": 443, "bytes_out": 200_000_000, "duration_s": 600})
    expect("N-009", [], "large transfer to approved destination")
    ev.append({"source": "dns", "id": "N-010", "ts": ts(9, 35), "src_ip": USERS["bob@acme.example"]["ip"],
               "query": "mzxw6ytboi2dqnrvgq3tmzdfmfrgg3dfojsxg5dzmn2xmzlomr4hk5dz.x7k2.exfil-tunnel.example",
               "qtype": "TXT"})
    expect("N-010", ["R-NET-009"], "high-entropy long DNS label: tunnelling heuristic")
    ev.append({"source": "dns", "id": "N-011", "ts": ts(9, 36), "src_ip": USERS["bob@acme.example"]["ip"],
               "query": "www.acme.example", "qtype": "A"})
    expect("N-011", [], "normal DNS")
    ev.append(dict(ev[0]))   # N-001 re-delivered by the log shipper
    proxy("N-013", 9, 40, "alice@acme.example", "docs.competitor.example", FALCON_DOC.decode(), fname="falcon.txt")
    expect("N-013", ["R-CONF-006"], "confidential marking + 'Project Falcon' to competitor domain")
    proxy("N-014", 9, 45, "carol@acme.example", "payroll-vendor.example",
          f"employee {MYKAD[0]}\n", fname="new_hire.txt")
    expect("N-014", [], "single national ID by hr-payroll: R-PII-003 scoped out for hr-payroll")
    proxy("N-015", 9, 50, "erin@acme.example", "leads.marketplace.example",
          "\n".join(MYKAD + CNIC + SSNS[:1]), fname="leads.csv")
    expect("N-015", ["R-PII-002", "R-PII-003"], "6 national IDs to external marketplace")
    proxy("N-016", 9, 55, "erin@acme.example", "pos-support.vendor.example",
          "terminal log\n%B4111111111111111^SYNTHETIC/TEST^28121010000000000000?\n", fname="pos.log")
    expect("N-016", ["R-PCI-001", "R-PCI-019"], "PCI: full track data (SAD) in a POS log sent to a vendor")
    (F / "network_events.jsonl").write_text("\n".join(json.dumps(e) for e in ev) + "\n")


# ----------------------------------------------------------------------------- email
def _zip(members: dict[str, bytes], encrypted: set[str] = frozenset()) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zi = zipfile.ZipInfo(name, (2026, 11, 20, 10, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            if name in encrypted:
                # Fixture only: set the "encrypted" flag bit so the archive presents as password-protected.
                zi.flag_bits |= 0x1
            zf.writestr(zi, data)
    return buf.getvalue()


def _docx(text: str) -> bytes:
    xml = ('<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           'wordprocessingml/2006/main"><w:body>' +
           "".join(f"<w:p><w:r><w:t>{line}</w:t></w:r></w:p>" for line in text.splitlines()) +
           "</w:body></w:document>")
    return _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": xml.encode()})


def email() -> None:
    d = F / "email"
    d.mkdir(parents=True, exist_ok=True)
    manifest = []

    def mail(i, h, m, sender, to, subject, body, attachments=(), bcc=(), headers=None, msgid=None):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = sender, ", ".join(to), subject
        msg["Message-ID"] = msgid or f"<{i}@acme.example>"
        msg["Date"] = "Fri, 20 Nov 2026 %02d:%02d:00 +0000" % (h, m)
        for k, v in (headers or {}).items():
            msg[k] = v
        msg.set_content(body)
        for name, data, mt in attachments:
            maintype, subtype = mt.split("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
        fname = f"{i}.eml"
        (d / fname).write_bytes(bytes(msg))
        manifest.append({"file": fname, "envelope": {"message_id": i, "ts": ts(h, m), "sender": sender,
                                                     "recipients": list(to) + list(bcc)}})

    mail("E-001", 10, 1, "alice@acme.example", ["someone@personal-mail.example"], "for you",
         f"Here are the cards: {CARDS[0]} and {CARDS[2]}")
    expect("E-001", ["R-PCI-001", "R-PCI-021"], "cards to personal mailbox (also PCI 4.2.2: PAN by messaging)")
    csv = "account,iban\n" + "\n".join(f"{c},{IBANS[i % 2]}" for i, c in enumerate(CUSTOMERS[:5]))
    mail("E-002", 10, 5, "alice@acme.example", ["ops@partnerbank.example"], "Month-end settlement",
         "Attached settlement file.", [("settlement.csv", csv.encode(), "text/csv")])
    expect("E-002", [], "R-FIN-004 suppressed by active exception EX-001 (finance -> partnerbank)")
    mail("E-003", 10, 10, "bob@acme.example", ["ops@partnerbank.example"], "test",
         f"Please wire to {IBANS[0]}")
    expect("E-003", ["R-FIN-004"], "same destination but sender not in finance: exception does not cover")
    mail("E-004", 10, 15, "carol@acme.example", ["frank@acme.example"], "payroll",
         "SSNs: " + ", ".join(SSNS * 2))
    expect("E-004", [], "internal recipient only")
    mail("E-005", 10, 20, "erin@acme.example", ["buyer@prospect.example"], "price list",
         "Password in a separate mail.",
         [("pricelist.zip", _zip({"pricelist.xlsx": b"secret", "readme.txt": b"hello"}, {"pricelist.xlsx"}),
           "application/zip")])
    expect("E-005", ["R-EMAIL-010"], "password-protected archive member cannot be inspected")
    inner = _zip({"customers.csv": ("\n".join(CUSTOMERS[10:20])).encode()})
    mail("E-006", 10, 25, "dave@acme.example", ["dave.personal@personal-mail.example"], "backup",
         "my stuff", [("backup.zip", _zip({"nested/inner.zip": inner, "notes.txt": b"todo"}), "application/zip")])
    expect("E-006", ["R-FIN-004"], "EDM customer accounts found two archive levels deep")
    mail("E-007", 10, 30, "erin@acme.example", ["analyst@competitor.example"], "deck",
         "see attached", [("falcon.docx", _docx("Project Falcon board deck\nValuation discussion"),
                           "application/vnd.openxmlformats-officedocument.wordprocessingml.document")],
         headers={"msip_labels": "MSIP_Label_1111_Enabled=true; MSIP_Label_1111_Name=Confidential;"})
    expect("E-007", ["R-CONF-006"], "MIP 'Confidential' label + keyword inside DOCX")
    mail("E-008", 10, 35, "bob@acme.example", ["support@vendor.example"], "ticket 55120",
         f"Tracking 1Z999AA10123456784, invoice {CARDS_BAD[1]}, token: <redacted>, password=********\n"
         f"phone +60 3-1234 5678, build 2026-11-20-1234")
    expect("E-008", [], "FALSE-POSITIVE probe: tracking/invoice numbers, redacted secrets")
    mail("E-009", 10, 40, "alice@acme.example", ["frank@acme.example"], "server key", "key attached",
         [("server.pem", PEM.encode(), "application/x-pem-file")], bcc=["alice.home@personal-mail.example"])
    expect("E-009", ["R-CRED-005"], "private key; external recipient only in Bcc (envelope)")
    manifest.append(dict(manifest[0]))   # E-001 delivered twice by gateway retry
    mail("E-012", 10, 55, "frank@acme.example", ["alice@acme.example"], "refund",
         f"Customer card for the refund: {CARDS[1]}")
    expect("E-012", ["R-PCI-021"], "PCI 4.2.2: cleartext PAN by email, internal recipient too")
    mail("E-011", 10, 50, "erin@acme.example", ["buyer@prospect.example"], "contract", "pdf attached",
         [("contract.pdf", b"%PDF-1.4\n% synthetic\n", "application/pdf")])
    expect("E-011", ["R-EMAIL-010"], "PDF without a text layer and no OCR text: reported as uninspectable")
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2))


# ----------------------------------------------------------------------------- endpoint
def endpoint() -> None:
    ev = []
    dev_fin = {"vid": "0781", "pid": "5581", "serial": "FIN-BKP-7", "vendor": "SanDisk", "product": "Ultra",
               "kind": "usb_mass_storage"}
    dev_enc = {"vid": "0951", "pid": "1666", "serial": "ACME-ENC-0001", "vendor": "Kingston",
               "product": "IronKey", "kind": "usb_mass_storage"}
    dev_unk = {"vid": "0781", "pid": "5567", "serial": "4C530001230817", "vendor": "SanDisk",
               "product": "Cruzer", "kind": "usb_mass_storage"}
    dev_phone = {"vid": "18d1", "pid": "4ee1", "serial": "PIXEL-SYN-01", "vendor": "Google", "product": "Pixel",
                 "kind": "mtp_phone"}

    def mount(i, h, m, user, host, os_, dev):
        ev.append({"type": "device_mount", "id": i, "ts": ts(h, m), "user": user,
                   "groups": USERS[user]["groups"], "host": host, "os": os_, "device": dev})

    def copy(i, h, m, user, host, os_, dev, path, size, content=None, sha=None, labels=None, encrypted=False):
        rec = {"type": "file_copy", "id": i, "ts": ts(h, m), "user": user, "groups": USERS[user]["groups"],
               "host": host, "os": os_, "device": dev, "src_path": f"C:/Users/x/{path}", "dst_path": f"E:/{path}",
               "size": size, "sha256": sha, "labels": labels or [], "encrypted": encrypted}
        if content is not None:
            rec["content"] = content
        ev.append(rec)

    mount("D-001", 11, 1, "alice@acme.example", "WS-ALICE", "windows", dev_fin)
    expect("D-001", [], "approved device for alice")
    mount("D-002", 11, 5, "bob@acme.example", "WS-BOB", "windows", dev_fin)
    expect("D-002", ["R-EP-011"], "same device, but approval is scoped to alice")
    mount("D-003", 11, 10, "dave@acme.example", "MAC-DAVE", "macos", dev_unk)
    expect("D-003", ["R-EP-011"], "unknown USB stick")
    copy("D-004", 11, 12, "dave@acme.example", "MAC-DAVE", "macos", dev_unk, "cards.csv", 64,
         content=f"{CARDS[0]}\n{CARDS[1]}\n")
    expect("D-004", ["R-PCI-001", "R-PCI-020"], "card numbers copied to unapproved USB (PAN stored outside CDE)")
    copy("D-005", 11, 15, "erin@acme.example", "WS-ERIN", "windows", dev_enc, "ids.csv", 200,
         content="\n".join(SSNS * 2))
    expect("D-005", [], "national IDs to company-approved encrypted USB")
    copy("D-006", 11, 20, "dave@acme.example", "MAC-DAVE", "macos", dev_unk, "video.mp4", 50_000_000)
    expect("D-006", ["R-EP-012"], "50 MB file, content not extracted, to unapproved USB")
    mount("D-007", 11, 25, "bob@acme.example", "LNX-BOB", "linux", dev_phone)
    expect("D-007", ["R-EP-011"], "phone (MTP) connected")
    copy("D-008", 11, 26, "bob@acme.example", "LNX-BOB", "linux", dev_phone, "dump.sql", 15_000_000,
         content=f"{CARDS[0]}")
    expect("D-008", ["R-EP-012"], "Linux MTP: agent cannot read content -> only size rule fires (coverage gap)")
    copy("D-009", 11, 30, "erin@acme.example", "WS-ERIN", "windows", dev_unk, "secret.7z", 2_000_000,
         encrypted=True)
    expect("D-009", ["R-EP-013"], "encrypted file to unapproved USB")
    copy("D-010", 11, 35, "dave@acme.example", "MAC-DAVE", "macos", dev_unk, "plan.pdf", 90_000,
         labels=["Restricted"])
    expect("D-010", ["R-CONF-006"], "'Restricted' label from file metadata, no content needed")
    ev.append(dict(ev[3]))  # D-004 re-sent by agent after reconnect
    copy("D-012", 11, 40, "dave@acme.example", "MAC-DAVE", "macos", dev_unk, "falcon.txt", len(FALCON_DOC),
         sha=hashlib.sha256(FALCON_DOC).hexdigest())
    expect("D-012", ["R-CONF-006"], "document fingerprint match (hash only)")
    copy("D-013", 11, 45, "dave@acme.example", "MAC-DAVE", "macos", dev_unk, "invoice.txt", 80,
         content=f"Invoice {CARDS_BAD[0]} total 42.00")
    expect("D-013", [], "FALSE-POSITIVE probe: Luhn-invalid number")
    copy("D-014", 11, 50, "erin@acme.example", "WS-ERIN", "windows", dev_enc, "chargebacks.txt", 90,
         content=f"card {CARDS[0]} exp 12/28 CVV2: 123")
    expect("D-014", ["R-PCI-019", "R-PCI-020"],
           "PCI: PAN + CVV2 on an approved (non-CDE) drive: SAD must never be stored; PAN outside CDE")
    (F / "endpoint_events.jsonl").write_text("\n".join(json.dumps(e) for e in ev) + "\n")


# ----------------------------------------------------------------------------- cloud (SaaS + storage)
def cloud() -> None:
    ev = []

    def saas(i, h, m, src, op, user, tenant, file=None, share=None, **kw):
        rec = {"id": i, "ts": ts(h, m), "source": src, "operation": op, "user": user, "tenant": tenant}
        if file is not None:
            rec["file"] = file
        if share is not None:
            rec["share"] = share
        rec.update(kw)
        ev.append(rec)

    def store(i, h, m, src, op, bucket, public, user=None, key=None, obj=None, change=None):
        rec = {"id": i, "ts": ts(h, m), "source": src, "operation": op, "bucket": bucket, "public": public}
        for k, v in (("user", user), ("key", key), ("object", obj), ("change", change)):
            if v is not None:
                rec[k] = v
        ev.append(rec)

    def f(name, content=None, **kw):
        d = {"name": name, "size": len(content.encode()) if content else kw.pop("size", 1000)}
        if content is not None:
            d["content"] = content
        d.update(kw)
        return d

    saas("C-001", 12, 1, "m365", "upload", "bob@acme.example", "onedrive-personal",
         f("deploy.env", f"aws_access_key_id={AWS}\npassword = 'Tr0ub4dor&3xK9q'\n"))
    expect("C-001", ["R-CLOUD-017", "R-CRED-005"], "credentials uploaded to a personal (unsanctioned) OneDrive")
    saas("C-002", 12, 5, "m365", "upload", "carol@acme.example", "acme.sharepoint.com",
         f("payroll.csv", "\n".join(SSNS * 2)))
    expect("C-002", [], "sensitive data in the sanctioned corporate SharePoint - allowed")
    saas("C-003", 12, 10, "m365", "share", "alice@acme.example", "acme.sharepoint.com",
         f("payments.xlsx", f"beneficiary {IBANS[0]}"), {"scope": "external", "recipients": ["advisor@consultancy.example"]})
    expect("C-003", ["R-FIN-004"], "IBAN shared externally; EX-001 covers partnerbank only")
    saas("C-004", 12, 15, "gworkspace", "share", "dave@acme.example", "drive:acme.example",
         f("leads.csv", "\n".join(MYKAD + CNIC + SSNS[:1])), {"scope": "anyone"})
    expect("C-004", ["R-CLOUD-014", "R-PII-002", "R-PII-003"], "6 national IDs behind an anyone-with-the-link share")
    saas("C-005", 12, 20, "box", "share", "erin@acme.example", "acme.box.com",
         f("brochure.txt", "Acme Widgets 2027 product brochure - public pricing"), {"scope": "anyone"})
    expect("C-005", [], "anyone-link by sales: suppressed by active exception EX-003")
    saas("C-006", 12, 25, "slack", "share", "erin@acme.example", "acme.slack.com",
         f("card-test.txt", f"use card {CARDS[1]}"), {"scope": "external", "recipients": ["partner@vendor.example"]})
    expect("C-006", ["R-PCI-001"], "card number posted to a Slack Connect channel with an external partner")
    saas("C-007", 12, 30, "gworkspace", "download", "dave@acme.example", "drive:acme.example",
         managed_device=False, bytes=2_000_000_000, file_count=1200)
    expect("C-007", ["R-CLOUD-016"], "2 GB / 1,200 files downloaded to an unmanaged device")
    saas("C-008", 12, 31, "gworkspace", "download", "alice@acme.example", "drive:acme.example",
         managed_device=True, bytes=2_000_000_000, file_count=900)
    expect("C-008", [], "large download to a managed device")
    store("C-009", 12, 35, "s3", "exposure_change", "acme-reports", True, user="bob@acme.example",
          change={"setting": "BlockPublicAccess", "from": "on", "to": "off"})
    expect("C-009", ["R-CLOUD-015"], "S3 bucket made public")
    store("C-010", 12, 36, "s3", "object_scan", "acme-reports", True, key="exports/q3.csv",
          obj=f("q3.csv", f"{CARDS[0]}\n{CARDS[2]}"))
    expect("C-010", ["R-PCI-001", "R-PCI-020"], "card numbers in a now-public bucket (also PAN outside CDE)")
    store("C-011", 12, 40, "azure_blob", "object_created", "acmestore/hr", False, user="carol@acme.example",
          key="ids.csv", obj=f("ids.csv", "\n".join(SSNS * 2)))
    expect("C-011", [], "sensitive data in a sanctioned private container")
    store("C-012", 12, 45, "gcs", "object_created", "dave-temp-share", False, user="dave@acme.example",
          key="falcon.txt", obj=f("falcon.txt", FALCON_DOC.decode()))
    expect("C-012", ["R-CONF-006"], "confidential doc copied to an unsanctioned (personal) bucket")
    store("C-013", 12, 50, "oss", "object_scan", "acme-cdn", True, key="backup.7z",
          obj=f("backup.7z", size=40_000_000, encrypted=True))
    expect("C-013", ["R-CLOUD-018"], "encrypted archive in a public OSS bucket - cannot inspect")
    saas("C-014", 12, 52, "m365", "share", "alice@acme.example", "acme.sharepoint.com",
         f("card.txt", CARDS[0]), {"scope": "users", "recipients": ["frank@acme.example"]})
    expect("C-014", [], "shared internally only")
    saas("C-015", 12, 54, "gworkspace", "share", "bob@acme.example", "drive:acme.example",
         f("ticket.txt", f"Order {CARDS_BAD[0]}, emp {SSNS_BAD[0]}, password=changeme, token: <redacted>"),
         {"scope": "external", "recipients": ["client@customer.example"]})
    expect("C-015", [], "FALSE-POSITIVE probe shared externally")
    ev.append(dict(ev[0]))   # C-001 re-delivered by the collector
    saas("C-017", 12, 58, "m365", "share", "erin@acme.example", "acme.sharepoint.com",
         {"name": "roadmap.pptx", "size": 2_000_000, "labels": ["Highly Confidential"]},
         {"scope": "external", "recipients": ["buyer@prospect.example"]})
    expect("C-017", ["R-CONF-006"], "'Highly Confidential' label shared externally (metadata only)")
    store("C-018", 13, 0, "s3", "object_created", "acme-cde-vault", False, user="frank@acme.example",
          key="settlements/2026-11.csv", obj=f("2026-11.csv", f"{CARDS[0]}\n{CARDS[1]}"))
    expect("C-018", [], "PCI: PAN inside the defined CDE bucket - expected location, no incident")
    store("C-019", 13, 2, "azure_blob", "object_created", "acmestore/finance", False, user="alice@acme.example",
          key="refunds.csv", obj=f("refunds.csv", f"{CARDS[2]}"))
    expect("C-019", ["R-PCI-020"], "PCI 12.10.7: PAN in a sanctioned but non-CDE container")
    (F / "cloud_events.jsonl").write_text("\n".join(json.dumps(e) for e in ev) + "\n")


if __name__ == "__main__":
    write_identity_and_edm()
    network()
    email()
    endpoint()
    cloud()
    (F / "expectations.json").write_text(json.dumps(EXPECT, indent=2, sort_keys=True))
    print(f"wrote fixtures to {F} ({len(EXPECT)} expectations)")
