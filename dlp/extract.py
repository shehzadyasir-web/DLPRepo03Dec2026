"""Server-side text extraction for formats the agent/gateway parsers do not read: PDF and images (OCR).

Parser isolation: every extraction runs in a separate process (pdftotext / tesseract) with a CPU-time limit,
an address-space limit, a wall-clock timeout and an input size cap. A malformed or hostile file can at worst
kill that child process; the DLP server only gets "not inspectable: <reason>" back. Nothing runs in the agent
or in a kernel component.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

try:                                # POSIX: rlimits in the child before exec
    import resource
except ImportError:                 # Windows: a Job Object carries the same limits (see _WinJob)
    resource = None

PDF_EXT = {".pdf"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif"}
MAX_PDF = 25 << 20
MAX_IMAGE = 10 << 20
MAX_PIXELS = 40_000_000          # decompression-bomb guard for images
TIMEOUT = 30
MEM_LIMIT = 768 << 20
MAX_SUBPROCESS_OUTPUT = 4 << 20   # cap stdout/stderr retained in the parent (hostile children)


@dataclass
class Extracted:
    text: str | None
    reason: str | None = None      # why there is no text
    method: str | None = None      # pdftotext | ocr


def _limits():                     # runs in the child before exec
    resource.setrlimit(resource.RLIMIT_CPU, (TIMEOUT, TIMEOUT))
    resource.setrlimit(resource.RLIMIT_AS, (MEM_LIMIT, MEM_LIMIT))
    os.setsid()


def _cap_output(blob: bytes) -> bytes:
    if len(blob) <= MAX_SUBPROCESS_OUTPUT:
        return blob
    return blob[:MAX_SUBPROCESS_OUTPUT]


class _WinJob:
    """Windows equivalent of the rlimits: a Job Object with a per-process memory cap, a per-process CPU-time
    cap, one active process (no grandchildren) and kill-on-close, so a hostile file cannot outlive _run."""

    def __init__(self, mem: int, cpu_seconds: int):
        import ctypes
        from ctypes import wintypes as W
        self.k32 = k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = W.HANDLE
        k32.OpenProcess.restype = W.HANDLE

        class IO(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("r", "w", "o", "rb", "wb", "ob")]

        class BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", W.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", W.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]

        class EXT(ctypes.Structure):
            _fields_ = [("Basic", BASIC), ("Io", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        self.h = k32.CreateJobObjectW(None, None)
        if not self.h:
            raise OSError(ctypes.get_last_error(), "CreateJobObject")
        info = EXT()
        # PROCESS_TIME | ACTIVE_PROCESS | PROCESS_MEMORY | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_JOB_CLOSE
        info.Basic.LimitFlags = 0x2 | 0x8 | 0x100 | 0x400 | 0x2000
        info.Basic.PerProcessUserTimeLimit = cpu_seconds * 10_000_000      # 100 ns units
        info.Basic.ActiveProcessLimit = 1
        info.ProcessMemoryLimit = mem
        if not k32.SetInformationJobObject(W.HANDLE(self.h), 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "SetInformationJobObject")

    def assign(self, pid: int):
        from ctypes import wintypes as W
        ph = self.k32.OpenProcess(0x0001 | 0x0100, False, pid)       # PROCESS_TERMINATE | PROCESS_SET_QUOTA
        try:
            if not ph or not self.k32.AssignProcessToJobObject(W.HANDLE(self.h), W.HANDLE(ph)):
                raise OSError("AssignProcessToJobObject failed")
        finally:
            if ph:
                self.k32.CloseHandle(W.HANDLE(ph))

    def close(self):
        if self.h:
            from ctypes import wintypes as W
            self.k32.CloseHandle(W.HANDLE(self.h))       # KILL_ON_JOB_CLOSE ends anything still running
            self.h = None


def sandbox_mode() -> str:
    """How extraction children are confined on this host (reported by /api/health and the tests)."""
    if resource is not None:
        return "rlimit"
    return "jobobject" if sys.platform == "win32" else "timeout-only"


def _run(cmd: list[str], data: bytes | None = None, mem: int = MEM_LIMIT,
         cpu: int = TIMEOUT) -> tuple[int, bytes, bytes]:
    if resource is not None:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=TIMEOUT, preexec_fn=_limits, check=False)
        return p.returncode, _cap_output(p.stdout), _cap_output(p.stderr)
    # Windows: start suspended is not exposed by subprocess, so the child is assigned to the job immediately
    # after creation; it cannot have read the (hostile) input yet because stdin is only written afterwards.
    job = _WinJob(mem, cpu) if sys.platform == "win32" else None
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        if job:
            try:
                job.assign(p.pid)
            except OSError:
                p.kill()
                raise
        out, err = p.communicate(data, timeout=TIMEOUT)
        return p.returncode, _cap_output(out), _cap_output(err)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        raise
    finally:
        if job:
            job.close()


def ocr_enabled() -> bool:
    return os.environ.get("DLP_OCR", "1") == "1" and shutil.which("tesseract") is not None


def _extract_via_go_worker(name: str, data: bytes) -> Extracted | None:
    url = os.environ.get("DLP_GO_WORKER_URL")
    if not url:
        return None
    import base64
    import json
    import urllib.request
    body = json.dumps({"filename": name, "data_base64": base64.b64encode(data).decode()}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/v1/extract", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            got = json.loads(r.read())
    except Exception as e:  # noqa: BLE001
        return Extracted(None, f"worker error: {type(e).__name__}")
    if got.get("text"):
        return Extracted(got["text"], method=got.get("method") or "worker")
    return Extracted(None, got.get("reason") or "worker returned no text")


def extract(name: str, data: bytes) -> Extracted:
    via_worker = _extract_via_go_worker(name, data)
    if via_worker is not None and (via_worker.text is not None or via_worker.reason):
        if via_worker.text is not None:
            return via_worker
        ext = os.path.splitext(name.lower())[1]
        if via_worker.reason and "delegated" in via_worker.reason and ext in PDF_EXT | IMAGE_EXT:
            pass  # fall through to local pdftotext/OCR
        elif via_worker.reason and "delegated" not in (via_worker.reason or ""):
            return via_worker
    ext = os.path.splitext(name.lower())[1]
    try:
        if ext in PDF_EXT:
            return _pdf(data)
        if ext in IMAGE_EXT:
            return _image(data)
    except subprocess.TimeoutExpired:
        return Extracted(None, f"extraction timed out after {TIMEOUT}s")
    except Exception as e:  # noqa: BLE001 - never fail the pipeline because of a hostile file
        return Extracted(None, f"extraction failed: {type(e).__name__}")
    from .legacy_extract import extract_legacy

    leg, why = extract_legacy(name, data)
    if leg:
        return Extracted(leg, method="legacy")
    if why:
        return Extracted(None, why)
    return Extracted(None, f"unsupported format '{ext or 'none'}'")


def _pdf(data: bytes) -> Extracted:
    if len(data) > MAX_PDF:
        return Extracted(None, "PDF larger than the extraction limit")
    if not data.startswith(b"%PDF"):
        return Extracted(None, "not a PDF")
    if b"/Encrypt" in data[:200000] or b"/Encrypt" in data[-20000:]:
        return Extracted(None, "password-protected / encrypted PDF")
    if not shutil.which("pdftotext"):
        return Extracted(None, "PDF extractor (poppler pdftotext) not installed")
    # a directory rather than NamedTemporaryFile: on Windows an open temp file cannot be read by the child
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "in.pdf")
        with open(src, "wb") as fh:
            fh.write(data)
        rc, out, _ = _run(["pdftotext", "-q", "-layout", "-l", "200", src, "-"])
    text = out.decode("utf-8", "replace") if rc == 0 else ""
    if text.strip():
        return Extracted(text, method="pdftotext")
    # no text layer (scanned PDF): OCR the first pages
    if not (ocr_enabled() and shutil.which("pdftoppm")):
        return Extracted(None, "scanned PDF without text layer (OCR not available)")
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "in.pdf")
        with open(src, "wb") as fh:
            fh.write(data)
        _run(["pdftoppm", "-r", "200", "-l", "5", "-png", src, os.path.join(d, "p")])
        texts = []
        for png in sorted(x for x in os.listdir(d) if x.endswith(".png")):
            with open(os.path.join(d, png), "rb") as fh:
                t = _image(fh.read())
            if t.text:
                texts.append(t.text)
    return Extracted("\n".join(texts), method="ocr") if texts else Extracted(None, "scanned PDF: OCR found no text")


def _tesseract_once(data: bytes, psm: int) -> str:
    rc, out, _ = _run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", str(psm)], data)
    return out.decode("utf-8", "replace") if rc == 0 else ""


def _image(data: bytes) -> Extracted:
    if len(data) > MAX_IMAGE:
        return Extracted(None, "image larger than the OCR limit")
    if not ocr_enabled():
        return Extracted(None, "OCR disabled or Tesseract not installed")
    try:
        from PIL import Image
        import io
        with Image.open(io.BytesIO(data)) as im:
            if im.width * im.height > MAX_PIXELS:
                return Extracted(None, "image dimensions exceed the OCR limit (possible decompression bomb)")
    except ImportError:
        pass
    except Exception:  # noqa: BLE001
        return Extracted(None, "corrupt or unsupported image")
    from .ocr_preprocess import run_tesseract_variants

    text, method = run_tesseract_variants(data, _tesseract_once)
    if text and text.strip():
        pub_method = "ocr" if (method or "").startswith("ocr") else (method or "ocr")
        return Extracted(text, method=pub_method)
    rc, out, _ = _run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"], data)
    text = out.decode("utf-8", "replace") if rc == 0 else ""
    return Extracted(text, method="ocr") if text.strip() else Extracted(None, "OCR found no text")
