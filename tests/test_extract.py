"""Server-side PDF / OCR extraction: real pdftotext and Tesseract, hostile inputs, end-to-end via email and endpoint."""
import base64
import io
import shutil

import pytest

from dlp import extract as X
from dlp.connectors.email import ExtractionBudget, extract_parts


def test_subprocess_output_cap():
    from dlp.extract import MAX_SUBPROCESS_OUTPUT, _cap_output
    assert len(_cap_output(b"x" * (MAX_SUBPROCESS_OUTPUT + 99))) == MAX_SUBPROCESS_OUTPUT


pytestmark = pytest.mark.skipif(not (shutil.which("tesseract") and shutil.which("pdftotext")),
                                reason="poppler/tesseract not installed")
CARD = "4111 1111 1111 1111"


def png(text, size=(900, 120)):
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", size, "white")
    try:
        f = ImageFont.truetype("DejaVuSansMono.ttf", 28)
    except OSError:
        f = ImageFont.load_default()
    ImageDraw.Draw(img).text((20, 40), text, fill="black", font=f)
    b = io.BytesIO(); img.save(b, "PNG"); return b.getvalue()


def pdf(text):
    from reportlab.pdfgen import canvas
    b = io.BytesIO(); c = canvas.Canvas(b); c.drawString(50, 750, text); c.save(); return b.getvalue()


def scanned_pdf(text):
    from PIL import Image
    im = Image.open(io.BytesIO(png(text, (1700, 300))))
    b = io.BytesIO(); im.convert("RGB").save(b, "PDF", resolution=200); return b.getvalue()


def test_pdf_text_layer():
    got = X.extract("a.pdf", pdf(f"Card {CARD}"))
    assert got.method == "pdftotext" and CARD in got.text


def test_scanned_pdf_falls_back_to_ocr():
    got = X.extract("scan.pdf", scanned_pdf(f"Card {CARD}"))
    assert got.method == "ocr" and "4111" in got.text.replace(" ", "")


def test_image_ocr():
    got = X.extract("shot.png", png(f"CNIC 35202-1234567-1"))
    assert got.method == "ocr" and "35202-1234567-1" in got.text


@pytest.mark.parametrize("name,data,reasons", [
    ("bad.pdf", b"%PDF-1.4\n garbage \x00\xff" * 50, ("no text",)),
    ("notpdf.pdf", b"MZ\x90\x00", ("not a PDF",)),
    ("enc.pdf", b"%PDF-1.4\n1 0 obj<</Encrypt 2 0 R>>endobj\n", ("encrypted",)),
    # Truncated PNG with a valid signature: Pillow reports "corrupt"; if Pillow is
    # absent, Tesseract may still run and return "OCR found no text". Either way
    # nothing is extracted (do not treat this as inspectable).
    ("bad.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 100, ("corrupt", "OCR found no text")),
    ("big.png", b"\x89PNG" + b"0" * (X.MAX_IMAGE + 1), ("larger",)),
])
def test_hostile_inputs_never_raise(name, data, reasons):
    got = X.extract(name, data)
    assert got.text is None
    assert any(r in (got.reason or "") for r in reasons), got.reason


def test_decompression_bomb_refused():
    from PIL import Image
    b = io.BytesIO(); Image.new("1", (8000, 8000)).save(b, "PNG")      # 64 MP, tiny file
    got = X.extract("bomb.png", b.getvalue())
    assert got.text is None and "decompression bomb" in got.reason


def test_child_timeout(monkeypatch):
    monkeypatch.setattr(X, "TIMEOUT", 1)
    monkeypatch.setattr(X, "_run", lambda *a, **k: (_ for _ in ()).throw(X.subprocess.TimeoutExpired("x", 1)))
    got = X.extract("a.pdf", pdf("x"))
    assert got.text is None and "timed out" in got.reason


def test_email_attachment_pdf_and_image_now_inspected():
    parts = extract_parts("statement.pdf", pdf(f"Card {CARD}"), [], 0, ExtractionBudget())
    assert parts[0].text and CARD in parts[0].text
    parts = extract_parts("photo.jpg", _jpg(f"Card {CARD}"), [], 0, ExtractionBudget())
    assert parts[0].text and "4111" in parts[0].text.replace(" ", "")


def _jpg(text):
    from PIL import Image
    b = io.BytesIO(); Image.open(io.BytesIO(png(text))).convert("RGB").save(b, "JPEG", quality=95); return b.getvalue()


def test_endpoint_event_with_file_b64_is_ocr_inspected():
    from dlp.connectors.endpoint import EndpointConnector
    rec = {"type": "file_copy", "os": "windows", "ts": "2026-11-26T10:00:00Z", "user": "u@acme.example", "host": "PC1",
           "src_path": "C:/x/scan.png", "dst_path": "E:/scan.png", "device": {"kind": "usb_mass_storage", "serial": "S1"},
           "size": 1, "sha256": "x", "file_b64": base64.b64encode(png(f"Card {CARD}")).decode()}
    evs = EndpointConnector()._normalize(rec)
    assert evs and any("4111" in (c.text or "").replace(" ", "") for c in evs[0].parts)
