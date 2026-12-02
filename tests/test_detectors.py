"""Detector unit tests on synthetic values: true positives, and false-positive probes."""
import pytest

from dlp import detectors as D


@pytest.mark.parametrize("text", ["4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005",
                                  "card:4111111111111111."])
def test_card_true_positive(text):
    assert D.detect_credit_card(text)


@pytest.mark.parametrize("text", [
    "4111 1111 1111 1112",              # Luhn fails
    "1234 5678 9012 3456",              # no issuer prefix
    "0000000000000000",                 # all same digit
    "DE89 3704 0044 0532 0130 00",      # IBAN fragments with 37-prefix group (passes Luhn by chance?)
    "ISBN 978-3-16-148410-0",
    "phone +60 3-1234 5678",
    "4111 11111 1111 111",              # unrealistic grouping
])
def test_card_false_positive_probes(text):
    assert D.detect_credit_card(text) == []


def test_iban_mod97():
    assert D.detect_iban("pay GB82 WEST 1234 5698 7654 32 now")
    assert D.detect_iban("GB82 WEST 1234 5698 7654 33") == []


def test_ssn_rules():
    assert D.detect_us_ssn("219-09-9999 and 078-05-1120") == ["219-09-9999", "078-05-1120"]
    assert D.detect_us_ssn("000-12-3456 666-01-2345 987-65-4321 123-00-4567 123-45-0000") == []


def test_mykad_date_and_place_validation():
    assert D.detect_my_mykad("id 900101-14-5678")
    assert D.detect_my_mykad("id 000229-08-4321")      # 2000 is a leap year
    assert D.detect_my_mykad("991399-14-1234") == []   # month 13
    assert D.detect_my_mykad("900101-00-5678") == []   # place code 00 invalid
    assert D.detect_my_mykad("010229-08-4321") == []   # 2001/1901 not leap


def test_cnic():
    assert D.detect_pk_cnic("35202-1234567-1") == ["35202-1234567-1"]
    assert D.detect_pk_cnic("85202-1234567-1") == []   # province digit 8 invalid


def test_credentials_and_placeholders():
    hits = D.detect_credentials("aws=AKIAIOSFODNN7EXAMPLE\npassword = 'Tr0ub4dor&3xK9q'")
    assert "AKIAIOSFODNN7EXAMPLE" in hits and any(h.startswith("password=") for h in hits)
    assert D.detect_credentials("-----BEGIN RSA PRIVATE KEY-----")
    for fp in ["password=changeme", "token: <redacted>,", "password=********", "api_key=${API_KEY}",
               "secret=aaaaaaaaaaaa"]:
        assert D.detect_credentials(fp) == [], fp


def test_exact_match_hashes_only():
    idx = D.ExactMatchIndex.build("acct", "salt", ["ACME-CUST-100230"])
    assert "ACME-CUST-100230" not in str(idx.hashes)
    assert idx.detect("ref acme-cust-100230 please") == ["acme-cust-100230"]
    assert idx.detect("ACME-CUST-100231") == []


def test_keywords_and_redact():
    det = D.make_keyword_detector(["Project Falcon"])
    assert det("re: project falcon timeline") == ["project falcon"]
    assert D.redact("4111111111111111") == "••••••••••••1111"
    assert D.redact("abc") == "***"
    assert D.redact("客户-١٢٣٤-ABCD") == "••-••••-ABCD"
    assert D.redact("e\u0301-12345678") == "••-••••5678"


# improvement plan: fewer false positives on labelled reference numbers and IBAN-shaped strings
@pytest.mark.parametrize("text", ["Order no. 4111111111111111 shipped", "Invoice #: 5555555555554444",
                                  "Tracking number 4111111111111111", "account no 6011111111111117",
                                  "PO-378282246310005"])
def test_labelled_reference_numbers_are_not_cards(text):
    assert D.detect_credit_card(text) == []


@pytest.mark.parametrize("text", ["Order 4111111111111111 paid by Visa card", "Customer card 4111 1111 1111 1111",
                                  "Invoice 5555555555554444 exp 12/30", "card 4111111111111111",
                                  "Visa-4111111111111111", "PAN-5555555555554444"])
def test_card_words_keep_the_detection(text):
    assert D.detect_credit_card(text)


@pytest.mark.parametrize("iban,ok", [("PK36SCBL0000001123456702", True), ("NO9386011117947", True),
                                     ("SA0380000000608010167519", True), ("DE89370400440532013000", True),
                                     ("XX89370400440532013000", False), ("DE89370400440532013000123", False)])
def test_iban_needs_a_real_country_and_its_length(iban, ok):
    assert D.iban_ok(iban) is ok


def test_iban_is_case_insensitive():
    # ISO 13616: the letters may be written in either case. The finder used to require uppercase.
    assert D.detect_iban("pay de89 3704 0044 0532 0130 00 today") == ["de89370400440532013000"]
    assert D.detect_iban("gb29nwbk60161331926819") == ["gb29nwbk60161331926819"]
    assert D.detect_iban("no9386011117947") == ["no9386011117947"]
