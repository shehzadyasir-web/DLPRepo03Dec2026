"""Legacy document text extraction (OLE/RTF/ODF/EML) aligned with agent/legacy.go."""
from __future__ import annotations

import re
import zipfile
from email import policy as em_policy
from email.parser import BytesParser
from io import BytesIO

OLE_MAGIC = b"\xd0\xcf\x11\xe0"
MAX_LEGACY = 5 << 20

LEGACY_EXT = {
    ".doc": "ole", ".xls": "ole", ".ppt": "ole", ".msg": "ole",
    ".rtf": "rtf",
    ".odt": "odf", ".ods": "odf", ".odp": "odf",
    ".eml": "eml",
}

_RTF_CTRL = re.compile(r"\\[a-z]+-?\d* ?|{|}|\\'[0-9a-fA-F]{2}")
_TAG = re.compile(r"<[^>]+>")


def extract_legacy(name: str, data: bytes) -> tuple[str | None, str | None]:
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    kind = LEGACY_EXT.get(ext)
    if not kind:
        return None, None
    if len(data) > MAX_LEGACY:
        return None, "legacy document larger than extraction limit"
    if kind == "rtf":
        return _rtf(data), None
    if kind == "odf":
        return _odf(data)
    if kind == "eml":
        return _eml(data)
    if kind == "ole":
        if b"Encry" in data or b"encryption" in data:
            return None, "encrypted legacy document"
        return _ole_scrape(data), None
    return None, None


def _rtf(data: bytes) -> str:
    s = data.decode("utf-8", "replace")
    i = s.find("\\rtf")
    if i > 0:
        s = s[i:]
    return _RTF_CTRL.sub("", s).strip()


def _odf(data: bytes) -> tuple[str | None, str | None]:
    try:
        zf = zipfile.ZipFile(BytesIO(data))
    except zipfile.BadZipFile:
        return None, "not a valid ODF archive"
    parts = []
    for name in zf.namelist():
        if name.endswith("content.xml"):
            parts.append(_TAG.sub(" ", zf.read(name)[: 2 << 20].decode("utf-8", "replace")))
    text = "\n".join(parts).strip()
    return (text or None), (None if text else "ODF content.xml empty")


def _eml(data: bytes) -> tuple[str | None, str | None]:
    try:
        msg = BytesParser(policy=em_policy.default).parsebytes(data)
    except Exception:
        return None, "invalid RFC822 message"
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body = (part.get_payload(decode=True) or b"")[: 1 << 20].decode("utf-8", "replace")
                break
    else:
        body = (msg.get_payload(decode=True) or b"")[: 1 << 20].decode("utf-8", "replace")
    subj = msg.get("Subject", "")
    return f"{subj}\n{body}".strip(), None


def _ole_scrape(data: bytes) -> str:
    if not data.startswith(OLE_MAGIC):
        return _ascii_runs(data)
    return _ascii_runs(data) + "\n" + _utf16_runs(data)


def _ascii_runs(data: bytes) -> str:
    out, cur = [], []
    for c in data:
        if 32 <= c < 127:
            cur.append(chr(c))
        else:
            if len(cur) >= 6:
                out.append("".join(cur))
            cur = []
    if len(cur) >= 6:
        out.append("".join(cur))
    return "\n".join(out)


def _utf16_runs(data: bytes) -> str:
    lines = []
    run = []
    for i in range(0, len(data) - 1, 2):
        r = data[i] | (data[i + 1] << 8)
        if 32 <= r < 0xD800:
            run.append(chr(r))
            if len(run) > 500:
                lines.append("".join(run))
                run = []
        else:
            run = []
    if run:
        lines.append("".join(run))
    return "\n".join(lines)