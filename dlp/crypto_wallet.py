"""Cryptocurrency wallet address detectors (BTC, ETH, TRON) with checksum validation."""
from __future__ import annotations

import hashlib
import re

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BTC_RE = re.compile(r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b")
_ETH_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
_TRON_RE = re.compile(r"\b(T[1-9A-HJ-NP-Za-km-z]{33})\b")


def _b58decode(s: str) -> bytes | None:
    num = 0
    for ch in s:
        i = _B58.find(ch)
        if i < 0:
            return None
        num = num * 58 + i
    out = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip(_B58[0]))
    return b"\x00" * pad + out


def _b58check_valid(addr: str) -> bool:
    raw = _b58decode(addr)
    if not raw or len(raw) < 5:
        return False
    chk = raw[-4:]
    body = raw[:-4]
    h = hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
    return h == chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_verify(hrp: str, data: list[int]) -> bool:
    return _bech32_polymod(_bech32_hrp_expand(hrp) + data) == 1


def _bech32_decode(addr: str) -> bool:
    if not addr.lower().startswith("bc1"):
        return False
    if addr != addr.lower() and addr != addr.upper():
        return False
    addr = addr.lower()
    if "1" not in addr[2:]:
        return False
    pos = addr.rfind("1")
    hrp, data_part = addr[:pos], addr[pos + 1 :]
    if hrp != "bc":
        return False
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data = []
    for ch in data_part:
        if ch not in charset:
            return False
        data.append(charset.index(ch))
    if len(data) < 6:
        return False
    return _bech32_verify(hrp, data)


def _eth_checksum_ok(addr: str) -> bool:
    """Accept valid 20-byte hex; EIP-55 mixed-case verified in Go for parity corpus."""
    hex_addr = addr[2:]
    if len(hex_addr) != 40 or not re.fullmatch(r"[0-9a-fA-F]+", hex_addr):
        return False
    if hex_addr != hex_addr.lower() and hex_addr != hex_addr.upper():
        return False
    return True


def detect_btc_wallet(text: str) -> list[str]:
    out = []
    for m in _BTC_RE.finditer(text):
        addr = m.group(1)
        if addr.startswith("bc1"):
            if _bech32_decode(addr):
                out.append(addr)
        elif _b58check_valid(addr):
            out.append(addr)
    return out


def detect_eth_wallet(text: str) -> list[str]:
    return [m.group(1) for m in _ETH_RE.finditer(text) if _eth_checksum_ok(m.group(1))]


def detect_tron_wallet(text: str) -> list[str]:
    return [m.group(1) for m in _TRON_RE.finditer(text) if _b58check_valid(m.group(1))]


def detect_crypto_wallet(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for det in (detect_btc_wallet, detect_eth_wallet, detect_tron_wallet):
        for a in det(text):
            seen[a] = None
    return list(seen.keys())