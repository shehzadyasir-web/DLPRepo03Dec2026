"""EIP-55 Ethereum address checksum (Keccak-256)."""
from __future__ import annotations

import hashlib


def _keccak256(data: bytes) -> bytes:
    from Crypto.Hash import keccak  # type: ignore[import-untyped]

    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def eip55_checksum(addr: str) -> str:
    raw = addr.lower().removeprefix("0x")
    if len(raw) != 40:
        raise ValueError("bad eth address")
    hashed = _keccak256(raw.encode("ascii")).hex()
    out = ["0x"]
    for i, ch in enumerate(raw):
        if ch in "0123456789":
            out.append(ch)
        elif int(hashed[i], 16) >= 8:
            out.append(ch.upper())
        else:
            out.append(ch)
    return "".join(out)


def eth_checksum_valid(addr: str) -> bool:
    if not addr.startswith("0x") or len(addr) != 42:
        return False
    hex_addr = addr[2:]
    if not all(c in "0123456789abcdefABCDEF" for c in hex_addr):
        return False
    if hex_addr == hex_addr.lower() or hex_addr == hex_addr.upper():
        return True
    try:
        return eip55_checksum(addr) == addr
    except ValueError:
        return False