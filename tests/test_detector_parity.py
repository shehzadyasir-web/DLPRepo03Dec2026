"""The agent's Go detectors (offline / pre-submit decisions) must agree with the server's Python detectors."""
import json
import os
import subprocess

import pytest

from conftest import ROOT
from dlp import detectors as D

GO = os.environ.get("GO") or __import__("shutil").which("go") or "/usr/local/go/bin/go"
CASES = [
    "4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444", "378282246310005", "6011111111111117",
    "2223000048400011", "3530111333300000", "30569309025904", "6200000000000005", "ref 1234567812345670",
    "phone 0300-1234567-12", "order 4111111111111112", "11111111111111111", "x4111111111111111y",
    "DE89 3704 0044 0532 0130 00", "GB29NWBK60161331926819", "GB29NWBK60161331926818",
    "SSN 123-45-6789", "000-12-3456", "666-12-3456", "923-45-6789",
    "CNIC 35202-1234567-1", "82101-1234567-9", "MyKad 900101-14-5678", "991332-14-5678",
    "%B4111111111111111^SYNTHETIC/TEST^28121010000000000000?", ";5555555555554444=28121010000000000?",
    "card 4111 1111 1111 1111 CVV2: 123", "CVV2: 123", "PAN 5555555555554444 PIN: 4321", "door PIN: 1234",
    "AKIAIOSFODNN7EXAMPLE", "-----BEGIN RSA PRIVATE KEY-----", "password = 'S3cr3t!Value#2026'",
    "password=changeme", "api_key: ${API_KEY}", "token = xxxxxxxxxxxx",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "mail alice@acme.example and bob@x.io",
    "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10",
    "L898902C37UTO7408122F1204159ZE184226B<<<<<10",
    "import os\nfrom x import y\ndef f(a):\n    return a\nclass A:\n    pass\nif (x) {\n}\nconst a = 1\n",
    "We discussed the import of goods and the class of 2026.",
    "Payslip\nEmp ID E1023  Basic Salary PKR 185,000.00\nHouse allowance 45,000\nNet pay 217,500",
    "The salary of a typical engineer is 1,000,000 per year",
    "name,email,phone\nAli,ali@example.pk,+92 300 1234567\nSara,sara@x.com,0321-7654321,1990-04-02",
    "db_password = '7Xfd2Z6!b9c42Z!9'", "GITHUB_TOKEN=ghp_9f8a7Bc6D5e4F3a2B1c0", "db_password = changeme",
    "call 0300-1234567 or mail x@y.io", "born 12/03/1985 phone 555 1234 567",
    # improvement plan: labelled reference numbers are not cards unless card words are near; IBAN country lengths
    "Order no. 4111111111111111 shipped", "Invoice #: 5555555555554444", "Tracking number 4111111111111111",
    "Order 4111111111111111 paid by Visa card", "Customer card 4111 1111 1111 1111 exp 12/30",
    "Ref: 378282246310005 (amex)", "account no 6011111111111117", "4111111111111111 order",
    "PK36SCBL0000001123456702", "PK36 SCBL 0000 0011 2345 6702", "XX89370400440532013000", "DE89370400440532013000123",
    "NO9386011117947", "SA0380000000608010167519",
    "Visa-4111111111111111", "PAN-5555555555554444", "order-4111111111111111",
    "pay de89 3704 0044 0532 0130 00 today", "gb29nwbk60161331926819", "no9386011117947",
    "BTC 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "eth 0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
    "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", "fake btc 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2x",
]


def fixture_texts():
    out = []
    for f in ("network_events.jsonl", "endpoint_events.jsonl", "cloud_events.jsonl"):
        for line in (ROOT / "fixtures" / f).read_text().splitlines():
            r = json.loads(line)
            for k in ("content", "body", "text"):
                if isinstance(r.get(k), str):
                    out.append(r[k])
            obj = r.get("object") or {}
            if isinstance(obj.get("content"), str):
                out.append(obj["content"])
    return out


@pytest.fixture(scope="module")
def agent_bin(tmp_path_factory):
    if not os.path.exists(GO):
        pytest.skip("Go toolchain not available")
    out = tmp_path_factory.mktemp("bin") / ("dlp-agent.exe" if os.name == "nt" else "dlp-agent")
    subprocess.run([GO, "build", "-o", str(out), "."], cwd=ROOT / "agent", check=True, timeout=300)
    return out


def test_go_and_python_detectors_agree(agent_bin):
    texts = CASES + fixture_texts()
    inp = "".join(json.dumps({"text": t}) + "\n" for t in texts)
    res = subprocess.run([str(agent_bin), "detect"], input=inp, capture_output=True, text=True, timeout=60, check=True)
    go = [json.loads(l) for l in res.stdout.splitlines()]
    assert len(go) == len(texts)
    diffs = []
    for t, g in zip(texts, go):
        py = {k: fn(t) for k, fn in D.BUILTIN.items() if fn(t)}
        if py != g:
            diffs.append((t[:80], py, g))
    assert not diffs, diffs[:5]
    assert len(texts) > 50


def test_card_context_in_multilingual_text(agent_bin):
    pan = "4111111111111111"  # published synthetic Visa test number
    labeled = [
        (f"Visa – ادائیگی کی تفصیلات برائے خریداری، order: {pan}", True),
        (f"invoice: {pan}，這筆交易使用的付款方式如下，請核對後再保存： Visa", True),
        (f"Visa {'🙂' * 51} order: {pan}", True),  # Visa starts exactly 64 characters before the PAN
        (f"Visa {'🙂' * 52} order: {pan}", False),
        (f"order: {pan}。{'界' * 42} Visa", True),  # Visa ends exactly 48 characters after the PAN
        (f"order: {pan}。{'界' * 43} Visa", False),
        (f"付款記錄，order: {pan}", False),
        (f"Visa order: {pan}", True),
        ("Visa order: 4111111111111112", False),
    ]
    records = "".join(json.dumps({"text": text}) + "\n" for text, _ in labeled)
    run = subprocess.run([str(agent_bin), "detect"], input=records, capture_output=True,
                         text=True, check=True, timeout=60)
    expected = [label for _, label in labeled]
    assert [bool(D.detect_credit_card(text)) for text, _ in labeled] == expected
    assert [bool(json.loads(line).get("credit_card")) for line in run.stdout.splitlines()] == expected
