"""Content detectors.

Three families, matching the requirements:
  * validated patterns  - regex candidate + checksum/structure validation
                          (Luhn, IBAN mod-97, SSN area rules, MyKad date, ...)
  * exact data match    - salted SHA-256 fingerprints of a sensitive dataset;
                          the plaintext dataset is never loaded into the engine
  * classification      - labels supplied by the source (MIP / Titus / file
                          metadata) plus document fingerprints

Every detector is a pure function `text -> list[str]` of raw matches so that
they are trivial to unit-test with synthetic data.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterable

from .crypto_wallet import detect_crypto_wallet


# --------------------------------------------------------------------------- helpers

def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# IBAN length per country (SWIFT IBAN registry). A string that only looks like an IBAN and passes mod-97 by chance
# (about 1 in 97) is rejected unless its country code exists and its length is that country's.
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27, "BR": 29,
    "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
    "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
    "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29,
    "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24,
    "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
    "YE": 30,
}


def iban_ok(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if not 15 <= len(s) <= 34 or IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    s = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in s)
    return int(num) % 97 == 1


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


# --------------------------------------------------------------------------- validated patterns

# A hyphen or space only continues a number when a digit is on its left ("4111-1111", "12-4111…").
# "Visa-4111…" and "PAN-4111…" are still card numbers; the old lookbehind treated that hyphen like one.
_CC = re.compile(r"(?<!\d)(?<!\d[ -])(?:\d[ -]?){13,19}(?![\d-])")
# Card brand IIN ranges and PAN lengths (Visa, Mastercard incl. 2-series, Amex, Discover, JCB, Diners,
# UnionPay, Maestro). A candidate must match a brand range AND that brand's lengths AND pass Luhn.
_BRANDS: list[tuple[str, list[tuple[int, int]], set[int]]] = [
    ("visa", [(4, 4)], {13, 16, 19}),
    ("mastercard", [(51, 55), (2221, 2720)], {16}),
    ("amex", [(34, 34), (37, 37)], {15}),
    ("discover", [(6011, 6011), (644, 649), (65, 65), (622126, 622925)], {16, 17, 18, 19}),
    ("jcb", [(3528, 3589)], {16, 17, 18, 19}),
    ("diners", [(300, 305), (36, 36), (38, 39)], {14, 15, 16, 17, 18, 19}),
    ("unionpay", [(62, 62), (81, 81)], {16, 17, 18, 19}),
    ("maestro", [(50, 50), (56, 58), (6304, 6304), (6759, 6759), (6761, 6763)], {13, 14, 15, 16, 17, 18, 19}),
]


def card_brand(digits: str) -> str | None:
    for brand, ranges, lengths in _BRANDS:
        if len(digits) not in lengths:
            continue
        for lo, hi in ranges:
            n = len(str(lo))
            if lo <= int(digits[:n]) <= hi:
                return brand
    return None


_CC_GROUPINGS = {(4, 4, 4, 4), (4, 6, 5), (4, 6, 4), (4, 4, 4, 4, 3), (4, 4, 4, 1), (4, 4, 4, 2), (4, 4, 4, 3)}


# A number labelled as an order / invoice / tracking / reference / account number right before it is not reported as
# a card, unless card words are also nearby (improvement plan: random 13-19 digit references pass brand + Luhn checks
# about 1 time in 10). Mirrored in agent/detect.go; tests/test_detector_parity.py keeps them equal.
_PAN_LABEL_BEFORE = re.compile(
    r"(?i)\b(?:order|invoice|inv|tracking|reference|ref|po|purchase\s+order|transaction|txn|imei|serial|account|acct|"
    r"customer|policy|ticket|case|booking|confirmation|shipment|awb|waybill)\b(?:\s*(?:no\.?|number|nr|num|id|#))?"
    r"[\s:#.=-]{0,4}$")
_PAN_CARD_WORDS = re.compile(r"(?i)\b(?:cards?|credit|debit|visa|mastercard|amex|american\s+express|discover|jcb|"
                             r"maestro|unionpay|diners|pan|cvv2?|cvc2?|expir\w*|exp)\b")


def _labelled_not_card(text: str, s: int, e: int) -> bool:
    if not _PAN_LABEL_BEFORE.search(text[max(0, s - 32):s]):
        return False
    return not _PAN_CARD_WORDS.search(text[max(0, s - 64):min(len(text), e + 48)])


def detect_credit_card(text: str) -> list[str]:
    """Luhn + issuer prefix + realistic digit grouping (rejects IBAN/phone fragments that pass Luhn by chance), and
    numbers labelled as order/invoice/reference numbers without card words nearby."""
    out = []
    for m in _CC.finditer(text):
        groups = tuple(len(g) for g in re.split(r"[ -]", m.group().strip(" -")))
        if len(groups) > 1 and groups not in _CC_GROUPINGS:
            continue
        digits = re.sub(r"[ -]", "", m.group())
        if 13 <= len(digits) <= 19 and card_brand(digits) and luhn_ok(digits) and len(set(digits)) > 1 \
                and not _labelled_not_card(text, m.start(), m.end()):
            out.append(digits)
    return out


# IBANs are case-insensitive (ISO 13616). The checksum check uppercases; the finder has to as well.
_IBAN = re.compile(r"(?i)\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")


def detect_iban(text: str) -> list[str]:
    return [m.group().replace(" ", "") for m in _IBAN.finditer(text) if iban_ok(m.group())]


_SSN = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")


def detect_us_ssn(text: str) -> list[str]:
    out = []
    for m in _SSN.finditer(text):
        a, g, s = m.groups()
        if a in ("000", "666") or a.startswith("9") or g == "00" or s == "0000":
            continue
        out.append(m.group())
    return out


# Malaysian MyKad: YYMMDD-PB-###G ; PB = place of birth code (01-16, 21-59, 60-68, 71-72, 74-79, 82-99)
_MYKAD = re.compile(r"\b(\d{2})(\d{2})(\d{2})-(\d{2})-(\d{4})\b")
_MYKAD_PB = set(range(1, 17)) | set(range(21, 60)) | set(range(60, 69)) | {71, 72} | set(range(74, 80)) | set(range(82, 99))
_MYKAD_COMPACT_CTX = re.compile(
    r"(?i)\b(?:mykad|my\s*kad|nric|ic\s*no|identity\s*card|kad\s*pengenalan|\bic\b|\bkp\b|no\s*kp|no\.?\s*k/p)\b",
)


_MYKAD_COMPACT = re.compile(r"\b(\d{2})(\d{2})(\d{2})(\d{2})(\d{4})\b")


def _mykad_valid(yy: str, mm: str, dd: str, pb: str) -> bool:
    code = int(pb)
    if code not in _MYKAD_PB or code == 99:
        return False
    for century in (1900, 2000):
        try:
            _dt.date(century + int(yy), int(mm), int(dd))
            return True
        except ValueError:
            continue
    return False


def detect_my_mykad(text: str) -> list[str]:
    out = []
    seen: set[str] = set()
    for m in _MYKAD.finditer(text):
        yy, mm, dd, pb, _ = m.groups()
        if _mykad_valid(yy, mm, dd, pb) and m.group() not in seen:
            seen.add(m.group())
            out.append(m.group())
    for m in _MYKAD_COMPACT.finditer(text):
        yy, mm, dd, pb, tail = m.groups()
        if not _mykad_valid(yy, mm, dd, pb):
            continue
        if not _MYKAD_COMPACT_CTX.search(text[max(0, m.start() - 80) : m.end() + 80]):
            continue
        fmt = f"{yy}{mm}{dd}-{pb}-{tail}"
        if fmt not in seen:
            seen.add(fmt)
            out.append(fmt)
    return out


_GITHUB_TOKEN = re.compile(
    r"\b(?:gh[psour]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{80,})\b",
)


def detect_github_token(text: str) -> list[str]:
    return [m.group() for m in _GITHUB_TOKEN.finditer(text)]


# Pakistani CNIC: #####-#######-#  (first digit = province 1-7)
_CNIC = re.compile(r"\b([1-7]\d{4})-(\d{7})-(\d)\b")


def detect_pk_cnic(text: str) -> list[str]:
    return [m.group() for m in _CNIC.finditer(text)]


_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def detect_email_address(text: str) -> list[str]:
    return _EMAIL.findall(text)


# --------------------------------------------------------------------------- PCI sensitive authentication data
# PCI DSS v4.0.1 Req 3.3.1: SAD (full track data, card verification code, PIN / PIN block) must not be retained
# after authorization, even if encrypted. These detectors find it so the DLP can alert - and so the DLP itself
# never stores the matched values (see store.py: SAD samples are replaced before persistence).
_TRACK1 = re.compile(r"%?B(\d{13,19})\^[A-Z0-9 /.'-]{2,26}\^(\d{4})(\d{3})")
_TRACK2 = re.compile(r";?(?<!\d)(\d{13,19})=(\d{4})(\d{3})\d*\??")
_CVV = re.compile(r"(?i)\b(?:cvv2?|cvc2?|cid|cav2|csc|security\s+code|card\s+verification(?:\s+(?:value|code))?)"
                  r"\b\W{0,5}(?:is\W{0,3})?(\d{3,4})\b")
_PIN = re.compile(r"(?i)\bpin(?:\s*block)?\b\W{0,5}(?:is\W{0,3})?([0-9A-F]{16}|\d{4,6})\b")


def _valid_pan(d: str) -> bool:
    return 13 <= len(d) <= 19 and card_brand(d) is not None and luhn_ok(d)


def detect_track_data(text: str) -> list[str]:
    out = [m.group() for m in _TRACK1.finditer(text) if _valid_pan(m.group(1))]
    out += [m.group() for m in _TRACK2.finditer(text) if _valid_pan(m.group(1))]
    return out


def detect_card_verification(text: str) -> list[str]:
    """Card verification code (CVV2/CVC2/CID) - only when a valid PAN is present in the same content."""
    if not detect_credit_card(text) and not detect_track_data(text):
        return []
    return [m.group() for m in _CVV.finditer(text)]


def detect_pin_data(text: str) -> list[str]:
    """PIN or PIN block - only when a valid PAN is present in the same content."""
    if not detect_credit_card(text) and not detect_track_data(text):
        return []
    return [m.group() for m in _PIN.finditer(text)]


# --------------------------------------------------------------------------- credentials

_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_ASSIGN = re.compile(
    r"(?i)\b(?:[a-z0-9]+[_.-])*(password|passwd|pwd|secret|api[_-]?key|client[_-]?secret|token)\b\s*[:=]\s*['\"]?([^\s'\"]{8,})")
_PLACEHOLDERS = {"changeme", "password", "xxxxxxxx", "<redacted>", "********", "example1", "your_api_key_here"}


def detect_credentials(text: str) -> list[str]:
    out = _AWS_KEY.findall(text) + _PEM.findall(text) + _JWT.findall(text)
    for m in _SECRET_ASSIGN.finditer(text):
        raw_val = m.group(2)
        if re.fullmatch(r"<[^>]*>[.,;:]?|\$\{[^}]*\}[.,;:]?|\{\{[^}]*\}\}[.,;:]?|%\(?\w+\)?s?", raw_val):
            continue   # template placeholder: <redacted>, ${VAR}, {{var}}
        val = raw_val.rstrip(".,;:)]}")
        if val.lower() in _PLACEHOLDERS or set(val) <= {"*", "x", "X"}:
            continue
        if shannon_entropy(val) >= 3.0:
            out.append(f"{m.group(1)}={val}")
    return out


# --------------------------------------------------------------------------- identity documents
# ICAO 9303 TD3 passport machine-readable zone, line 2: number(9) check nationality(3) DOB(6) check sex
# expiry(6) check personal(14) check composite-check. Every check digit must validate (weights 7,3,1).
_MRZ2 = re.compile(r"(?m)^([A-Z0-9<]{9})(\d)([A-Z<]{3})(\d{6})(\d)([MF<X])(\d{6})(\d)([A-Z0-9<]{14})([0-9<])(\d)\s*$")


def _mrz_check(s: str) -> int:
    val = lambda c: 0 if c == "<" else (int(c) if c.isdigit() else ord(c) - 55)  # noqa: E731
    return sum(val(c) * (7, 3, 1)[i % 3] for i, c in enumerate(s)) % 10


def detect_passport_mrz(text: str) -> list[str]:
    out = []
    for m in _MRZ2.finditer(text.replace("\r", "")):
        num, c1, _, dob, c2, _, exp, c3, pers, c4, c5 = m.groups()
        if _mrz_check(num) != int(c1) or _mrz_check(dob) != int(c2) or _mrz_check(exp) != int(c3):
            continue
        if c4 != "<" and _mrz_check(pers) != int(c4):
            continue
        composite = num + c1 + dob + c2 + exp + c3 + pers + c4
        if _mrz_check(composite) != int(c5):
            continue
        out.append(num.rstrip("<"))
    return out


# --------------------------------------------------------------------------- document classifiers (rules, measured)
# Each returns one hit per qualifying line/row so rules can use min_matches as the volume threshold.
_CODE_LINE = re.compile(
    r"^\s*(?:def \w+\(|class \w+[(:]|import \w|from [\w.]+ import |#include\s*[<\"]|package \w+;?|func \w+\(|"
    r"(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+\w+\(|(?:const|let|var)\s+\w+\s*=|"
    r"function\s+\w+\s*\(|return\b.*;?$|if\s*\(.*\)\s*\{|for\s*\(.*\)\s*\{|\}\s*else\s*\{|"
    r"SELECT\s.+\sFROM\s|CREATE\s+TABLE\s|#!\s*/usr/bin/|using System;|namespace \w+)", re.M)


def detect_source_code(text: str) -> list[str]:
    lines = [l for l in text.splitlines() if l.strip()]
    hits = [m.group().strip()[:60] for m in _CODE_LINE.finditer(text)]
    # prose that mentions one keyword is not code: require density
    return hits if lines and len(hits) >= 5 and len(hits) / len(lines) >= 0.2 else []


_PAY_WORDS = re.compile(r"(?i)\b(basic\s+(?:pay|salary)|gross\s+(?:pay|salary)|net\s+(?:pay|salary)|salary|"
                        r"allowance|overtime|income\s+tax|withholding|eobi|provident\s+fund|payroll|pay\s*slip|"
                        r"deductions?|bonus)\b")
_AMOUNT = re.compile(r"(?i)(?:\b(?:pkr|rs\.?|usd|myr|rm|\$|eur)\s?)?\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\b|\b\d{4,7}\.\d{2}\b")
_EMP_ID = re.compile(r"(?i)\b(?:emp(?:loyee)?\s*(?:id|no|#)|staff\s*(?:id|no))\b|\bE\d{3,6}\b")


def detect_payroll(text: str) -> list[str]:
    """Payroll rows/payslips: payroll vocabulary plus money amounts; one hit per qualifying line."""
    if len(_PAY_WORDS.findall(text)) < 2:
        return []
    out = []
    for line in text.splitlines():
        if _AMOUNT.search(line) and (_PAY_WORDS.search(line) or _EMP_ID.search(line)):
            out.append(line.strip()[:80])
    return out


# no look-arounds: identical semantics in the agent's Go (RE2) port
_PHONE = re.compile(r"(?:^|[^\d])(?:\+?\d{1,3}[ -]?)?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,4}(?:$|[^\d])")


def detect_customer_records(text: str) -> list[str]:
    """Structured personal records: rows carrying two or more personal fields (email, phone, national ID,
    card, date of birth). One hit per row - a list of customers yields many."""
    out = []
    for line in text.splitlines():
        if len(line) > 2000:
            continue
        kinds = 0
        kinds += bool(_EMAIL.search(line))
        kinds += bool(_PHONE.search(line))
        kinds += bool(_CNIC.search(line) or _SSN.search(line) or _MYKAD.search(line))
        kinds += bool(re.search(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b\d{2}/\d{2}/(?:19|20)\d{2}\b", line))
        if kinds >= 2:
            out.append(line.strip()[:80])
    return out


# --------------------------------------------------------------------------- dictionaries

_REGEX_TIMEOUT_HIT = "__DLP_REGEX_TIMEOUT__"


def _regex_findall(pat, text: str, pattern: str) -> list[str]:
    """Evaluate a compiled pattern; raises PolicyError on timed evaluation failures."""
    from .policy import PolicyError
    from .safe_regex import timed_findall

    if hasattr(pat, "findall") and pat.__class__.__module__.startswith("re2"):
        try:
            return list(pat.findall(text))[:100]
        except Exception as ex:  # noqa: BLE001
            raise PolicyError(f"pattern evaluation failed: {ex}") from ex
    return timed_findall(pat, text)


def make_pattern_detector(pattern: str) -> Callable[[str], list[str]]:
    """Compile admin-supplied pattern with ReDoS guard (see dlp.safe_regex)."""
    import logging

    from .policy import PolicyError
    from .re2_regex import compile_pattern

    log = logging.getLogger("dlp.detectors")
    pat = compile_pattern(pattern)

    def _detect(text: str) -> list[str]:
        try:
            return _regex_findall(pat, text, pattern)
        except PolicyError as e:
            log.warning(
                "custom regex evaluation failed closed",
                extra={"pattern": pattern[:80], "error": str(e), "regex_timeout": True},
            )
            return [_REGEX_TIMEOUT_HIT]
        except Exception as e:  # noqa: BLE001 — never 500 the ingest path
            if "timed out" in str(e).lower():
                log.warning(
                    "custom regex evaluation failed closed",
                    extra={"pattern": pattern[:80], "error": str(e), "regex_timeout": True},
                )
                return [_REGEX_TIMEOUT_HIT]
            raise

    return _detect


def make_keyword_detector(keywords: Iterable[str]) -> Callable[[str], list[str]]:
    pats = [re.compile(r"(?i)\b" + re.escape(k) + r"\b") for k in keywords]

    def _detect(text: str) -> list[str]:
        out = []
        for p in pats:
            out += [m.group() for m in p.finditer(text)]
        return out
    return _detect


# --------------------------------------------------------------------------- exact data match

@dataclass
class ExactMatchIndex:
    """Salted SHA-256 fingerprints of sensitive values.

    Built offline from the authoritative dataset (e.g. customer account
    numbers). Only hashes are shipped to the engine, so a compromised engine
    host does not leak the dataset.
    """
    name: str
    salt: str
    hashes: set[str]
    token_pattern: re.Pattern = re.compile(r"[A-Za-z0-9-]{6,40}")

    @staticmethod
    def normalize(v: str) -> str:
        return re.sub(r"[\s-]", "", v).upper()

    def h(self, v: str) -> str:
        return hashlib.sha256((self.salt + self.normalize(v)).encode()).hexdigest()

    @classmethod
    def build(cls, name: str, salt: str, values: Iterable[str]) -> "ExactMatchIndex":
        idx = cls(name, salt, set())
        idx.hashes = {idx.h(v) for v in values}
        return idx

    def detect(self, text: str) -> list[str]:
        return [t for t in self.token_pattern.findall(text) if self.h(t) in self.hashes]


# --------------------------------------------------------------------------- registry

BUILTIN: dict[str, Callable[[str], list[str]]] = {
    "credit_card": detect_credit_card,
    "iban": detect_iban,
    "us_ssn": detect_us_ssn,
    "my_mykad": detect_my_mykad,
    "pk_cnic": detect_pk_cnic,
    "email_address": detect_email_address,
    "credentials": detect_credentials,
    "track_data": detect_track_data,
    "card_verification": detect_card_verification,
    "pin_data": detect_pin_data,
    "passport_mrz": detect_passport_mrz,
    "source_code": detect_source_code,
    "payroll": detect_payroll,
    "customer_records": detect_customer_records,
    "crypto_wallet": detect_crypto_wallet,
    "github_token": detect_github_token,
}


def redact(value: str) -> str:
    """Default redaction for evidence shown in the UI: keep shape + last 4."""
    if len(value) <= 4:
        return "*" * len(value)
    keep = 4 if len(value) >= 10 else 2
    masked = "".join(
        "•" if ch.isalnum() or unicodedata.category(ch).startswith("M") else ch
        for ch in value[:-keep]
    )
    return masked + value[-keep:]


# PCI data class of each built-in detector: drives masking, evidence handling and retention.
DATA_CLASS: dict[str, str] = {"credit_card": "pan", "track_data": "sad", "card_verification": "sad",
                              "pin_data": "sad"}


def truncate_pan(pan: str) -> str:
    """BIN (first 6) + last 4 - the maximum PCI DSS allows to be displayed (Req 3.4.1)."""
    d = re.sub(r"\D", "", pan)
    return d[:6] + "*" * (len(d) - 10) + d[-4:] if len(d) >= 13 else "*" * len(d)
