"""Email channel: outbound messages from an authorized mail gateway / provider.

Input is the raw RFC 5322 message plus the SMTP envelope (the envelope is
authoritative for recipients; Bcc is not in the headers). Production sources:
a gateway content-filter hook (Postfix milter, Exchange transport rule /
journal, Proofpoint / Mimecast API) or a provider API (Microsoft Graph,
Gmail API) — see docs/INTEGRATIONS.md.

Extraction
  * text/plain and text/html bodies (HTML tags stripped)
  * text-like attachments (txt, csv, json, xml, md, log, eml)
  * ZIP archives, recursively (depth / member / size limits => zip-bomb safe)
  * DOCX / XLSX / PPTX (OOXML = zip of XML) - text extracted
  * password-protected ZIP members => not inspectable, reported
  * anything else => not inspectable ("unsupported format"), reported
Classification labels: `X-Classification` header and Microsoft Purview
`msip_labels` header.
"""
from __future__ import annotations

import hashlib

from .. import extract as X
import html
import io
import re
import zipfile
from email import policy as email_policy
from email.parser import BytesParser
from typing import Any

from ..idfile import groups_for
from ..models import Channel, ContentPart, DlpEvent, Visibility
from .base import Connector

TEXT_EXT = {".txt", ".csv", ".json", ".xml", ".md", ".log", ".eml", ".yaml", ".yml", ".env", ".ini", ".cfg", ".pem"}
OOXML_EXT = {".docx", ".xlsx", ".pptx"}
MAX_DEPTH, MAX_MEMBERS, MAX_TOTAL_BYTES = 3, 200, 25 * 1024 * 1024
_TAG = re.compile(r"<[^>]+>")


def _strip_xml(s: str) -> str:
    return html.unescape(re.sub(r"\s+", " ", _TAG.sub(" ", s))).strip()


def _ext(name: str) -> str:
    n = name.lower()
    return n[n.rfind("."):] if "." in n else ""


class ExtractionBudget:
    def __init__(self) -> None:
        self.members = 0
        self.bytes = 0

    def take(self, n: int) -> bool:
        self.members += 1
        self.bytes += n
        return self.members <= MAX_MEMBERS and self.bytes <= MAX_TOTAL_BYTES

    def exhausted(self) -> bool:
        return self.members > MAX_MEMBERS or self.bytes > MAX_TOTAL_BYTES


def _declared_over_limit(info: zipfile.ZipInfo) -> bool:
    if info.file_size > MAX_TOTAL_BYTES:
        return True
    # compress_size 0 is not a ratio we can trust; the read cap below still bounds the inflate
    return bool(info.compress_size) and info.file_size / info.compress_size > 200


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
    """Inflate one member, never past MAX_TOTAL_BYTES, even when the header understates the size.

    Office files are zip archives too. The zip path refused a high compression ratio; the docx/xlsx/pptx
    path called ZipFile.read() with no cap, so a small document could expand without limit.
    """
    if _declared_over_limit(info):
        return None
    try:
        with zf.open(info) as src:
            blob = src.read(MAX_TOTAL_BYTES + 1)
    except Exception:  # noqa: BLE001 - a hostile member is uninspectable, not a crash
        return None
    if len(blob) > MAX_TOTAL_BYTES:
        return None
    return blob


def _bomb(name: str, size: int, sha: str | None, labels: list[str]) -> ContentPart:
    return ContentPart(name, None, size, sha, labels, False, "suspicious compression ratio (possible zip bomb)")


def extract_parts(name: str, data: bytes, labels: list[str], depth: int = 0,
                  budget: ExtractionBudget | None = None) -> list[ContentPart]:
    """Turn one attachment into one or more ContentParts. Never raises on bad input."""
    budget = budget or ExtractionBudget()
    sha = hashlib.sha256(data).hexdigest()
    ext = _ext(name)
    if not budget.take(len(data)):
        return [ContentPart(name, None, len(data), sha, labels, False, "extraction limit reached (size/member count)")]
    if ext in TEXT_EXT:
        return [ContentPart(name, data.decode("utf-8", "replace"), len(data), sha, labels)]
    if ext in OOXML_EXT or ext == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            return [ContentPart(name, None, len(data), sha, labels, False, "corrupt archive")]
        if ext in OOXML_EXT:
            texts, total = [], 0
            for info in zf.infolist():
                if budget.exhausted():
                    break
                if info.flag_bits & 0x1:
                    return [ContentPart(name, None, len(data), sha, labels, False, "password-protected document")]
                if not (info.filename.endswith(".xml") and ("word/" in info.filename or "xl/sharedStrings" in info.filename
                                                            or "ppt/slides/" in info.filename)):
                    continue
                blob = _read_member(zf, info)
                if blob is None or total + len(blob) > MAX_TOTAL_BYTES:
                    parts = [ContentPart(name, "\n".join(texts), len(data), sha, labels)] if texts else []
                    parts.append(_bomb(name, len(data), sha, labels))
                    return parts
                total += len(blob)
                texts.append(_strip_xml(blob.decode("utf-8", "replace")))
            return [ContentPart(name, "\n".join(texts), len(data), sha, labels)]
        if depth >= MAX_DEPTH:
            return [ContentPart(name, None, len(data), sha, labels, False, f"archive nesting deeper than {MAX_DEPTH}")]
        out = [ContentPart(name, "", len(data), sha, labels)]   # container record (for fingerprint / audit)
        for info in zf.infolist():
            if budget.exhausted():
                break
            if info.is_dir():
                continue
            member = f"{name}/{info.filename}"
            if info.flag_bits & 0x1:
                out.append(ContentPart(member, None, info.file_size, None, labels, False,
                                       "password-protected archive member"))
                continue
            blob = _read_member(zf, info)
            if blob is None:
                out.append(_bomb(member, info.file_size, None, labels))
                continue
            out += extract_parts(member, blob, labels, depth + 1, budget)
        return out
    if ext in X.PDF_EXT or ext in X.IMAGE_EXT:
        got = X.extract(name, data)            # sandboxed pdftotext / Tesseract OCR (dlp/extract.py)
        if got.text is not None:
            return [ContentPart(name, got.text, len(data), sha, labels)]
        if "password-protected" in (got.reason or ""):
            return [ContentPart(name, None, len(data), sha, labels, False, got.reason)]
        return [ContentPart(name, None, len(data), sha, labels, False, got.reason)]
    return [ContentPart(name, None, len(data), sha, labels, False, f"unsupported format '{ext or 'none'}'")]


def _labels_from_headers(msg) -> list[str]:
    labels = []
    if msg.get("X-Classification"):
        labels.append(str(msg["X-Classification"]).strip())
    mip = str(msg.get("msip_labels", ""))
    labels += re.findall(r"_Name=([^;]+);", mip)
    return labels


class EmailConnector(Connector):
    id = "mail-gateway"
    channel = Channel.EMAIL
    capabilities = {
        "observe": ["sender, envelope recipients (incl. Bcc), subject, size"],
        "inspect": ["bodies", "text attachments", "ZIP (recursive)", "DOCX/XLSX/PPTX text", "MIP/header labels"],
        "block": ["reject (5xx) / quarantine via gateway hook - simulated in prototype"],
        "cannot": ["password-protected archives/documents", "S/MIME or PGP encrypted bodies",
                   "PDF/images when pdftotext/Tesseract are not installed (reported as not inspectable)",
                   "mail sent outside the gateway (personal webmail -> see network channel)"],
    }

    def __init__(self, directory: dict[str, dict] | None = None):
        super().__init__()
        self.directory = directory or {}   # sender -> {groups: [...]}

    def _normalize(self, raw: Any) -> list[DlpEvent]:
        items = raw if isinstance(raw, list) else [raw]
        return [self._one(i["envelope"], i["message"]) for i in items]

    def _one(self, env: dict, message: bytes | str) -> DlpEvent:
        if isinstance(message, str):
            message = message.encode()
        msg = BytesParser(policy=email_policy.default).parsebytes(message)
        labels = _labels_from_headers(msg)
        parts: list[ContentPart] = []
        subject = str(msg.get("Subject", ""))
        if subject:
            parts.append(ContentPart("subject", subject, len(subject), None, labels))
        budget = ExtractionBudget()
        encrypted_body = msg.get_content_type() in ("application/pkcs7-mime", "multipart/encrypted")
        if encrypted_body:
            parts.append(ContentPart("body", None, len(message), None, labels, False, "S/MIME or PGP encrypted body"))
        else:
            for part in msg.walk():
                if part.is_multipart():
                    continue
                fname = part.get_filename()
                ctype = part.get_content_type()
                if fname:
                    data = part.get_payload(decode=True) or b""
                    parts += extract_parts(fname, data, labels, 0, budget)
                elif ctype in ("text/plain", "text/html"):
                    text = part.get_content()
                    if ctype == "text/html":
                        text = _strip_xml(text)
                    parts.append(ContentPart(f"body ({ctype})", text, len(text), None, labels))
        if env.get("truncated"):
            # A collector that stopped at its size cap must not present the prefix as the whole message.
            parts.append(ContentPart("message", None, len(message), None, labels, False,
                                     "message larger than the collector size limit; not fully inspected"))
        sender = env.get("sender") or str(msg.get("From", ""))
        rcpts = [r.lower() for r in env.get("recipients", [])]
        uninspectable = [p for p in parts if not p.inspectable]
        vis = Visibility.UNINSPECTABLE if uninspectable else Visibility.CONTENT
        groups = env.get("groups") or groups_for(self.directory, sender)
        return DlpEvent(Channel.EMAIL, "mail-gateway", "outbound_mail", env["ts"], sender, groups,
                        env.get("client_ip"), rcpts[0] if rcpts else None, rcpts, None, parts, vis,
                        len(message), env.get("message_id") or str(msg.get("Message-ID", "")) or None,
                        {"subject": subject, "recipient_count": len(rcpts),
                         "partially_inspected": bool(uninspectable) and len(uninspectable) < len(parts)})
