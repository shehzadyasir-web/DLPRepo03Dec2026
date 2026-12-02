"""Multi-factor authentication primitives for local console accounts (stdlib only).

* TOTP, RFC 6238 (HMAC-SHA1, 30 s, 6 digits), compatible with Google/Microsoft Authenticator, Authy,
  1Password, FreeOTP. +-1 step tolerance for clock skew, and replay protection: a code (time step) that
  has been used once can never be used again for that account.
* Passwords: scrypt (N=2^15, r=8, p=1, 16-byte salt), constant-time comparison.
* Recovery codes: 10 single-use codes, stored only as SHA-256 hashes.
* Session tokens: 256-bit random, stored only as SHA-256 hashes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6
PASSWORD_MIN = 12


# ------------------------------------------------------------------------------------------ TOTP
def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest: str = "sha1") -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32: str, at: float | None = None, digits: int = DIGITS) -> str:
    return hotp(_key(secret_b32), int((time.time() if at is None else at) // STEP), digits)


def verify_totp(secret_b32: str, code: str, last_step: int | None, at: float | None = None,
                window: int = 1) -> int | None:
    """Return the matched time step if `code` is valid and newer than `last_step`, else None."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    now = int((time.time() if at is None else at) // STEP)
    key = _key(secret_b32)
    for step in range(now - window, now + window + 1):
        if hmac.compare_digest(hotp(key, step), code):
            if last_step is not None and step <= last_step:
                return None                                  # replay of an already-used code
            return step
    return None


def otpauth_uri(username: str, secret_b32: str, issuer: str = "DLP Console") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?" + urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
                                                   "digits": DIGITS, "period": STEP})


def qr_svg(uri: str) -> str | None:
    """SVG QR code if the optional `segno` package is installed (manual entry always works)."""
    try:
        import io

        import segno
    except ImportError:
        return None
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=4, border=2)
    return buf.getvalue().decode()


# ------------------------------------------------------------------------------------------ passwords
def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt$32768$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(pw: str, stored: str | None) -> bool:
    if not stored:
        # equalize timing for unknown users (no username enumeration via response time)
        hashlib.scrypt(pw.encode(), salt=b"x" * 16, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
        return False
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=64 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


def password_problems(pw: str, username: str) -> list[str]:
    out = []
    if len(pw) < PASSWORD_MIN:
        out.append(f"at least {PASSWORD_MIN} characters")
    if username and username.split("@")[0].lower() in pw.lower():
        out.append("must not contain the username")
    if len(set(pw)) < 6:
        out.append("too few distinct characters")
    if not (any(c.isalpha() for c in pw) and any(c.isdigit() for c in pw)):
        out.append("must contain both letters and digits")              # PCI DSS 8.3.6
    return out


def temp_password() -> str:
    return secrets.token_urlsafe(15)


# ------------------------------------------------------------------------------------------ codes / tokens
def recovery_codes(n: int = 10) -> list[str]:
    return [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(n)]


def sha256(s: str) -> str:
    return hashlib.sha256(s.strip().lower().encode()).hexdigest()


def session_token() -> str:
    return "dlps_" + secrets.token_urlsafe(32)          # no dots: never confused with a JWT
