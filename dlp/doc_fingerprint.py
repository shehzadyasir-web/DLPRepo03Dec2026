"""Document fingerprinting with partial (chunk) match."""
from __future__ import annotations

import hashlib
from typing import Iterable

CHUNK_SIZE = 512
CHUNK_STEP = 64
SHINGLE_SIZE = 64
SHINGLE_STEP = 16
DEFAULT_MIN_CHUNKS = 2
MIN_SHINGLE_HITS = 3


def chunk_hashes(data: bytes, chunk_size: int = CHUNK_SIZE, step: int = CHUNK_STEP) -> list[str]:
    """Overlapping SHA-256 windows (partial document match)."""
    if not data:
        return []
    if len(data) <= chunk_size:
        return [hashlib.sha256(data).hexdigest()]
    out: list[str] = []
    end = max(1, len(data) - chunk_size + 1)
    for i in range(0, end, step):
        out.append(hashlib.sha256(data[i : i + chunk_size]).hexdigest())
    return list(dict.fromkeys(out))


def shingle_hashes(data: bytes, *, size: int = SHINGLE_SIZE, step: int = SHINGLE_STEP) -> list[str]:
    if len(data) < size:
        return []
    out: list[str] = []
    end = max(1, len(data) - size + 1)
    for i in range(0, end, step):
        out.append(hashlib.sha256(data[i : i + size]).hexdigest())
    return list(dict.fromkeys(out))


def line_hashes(data: bytes) -> list[str]:
    out: list[str] = []
    for line in data.splitlines():
        if line.strip():
            out.append(hashlib.sha256(line).hexdigest())
    return out


def index_from_bytes(data: bytes) -> dict:
    hs = list(dict.fromkeys(chunk_hashes(data) + shingle_hashes(data) + line_hashes(data)))
    return {
        "version": 2,
        "chunk_size": CHUNK_SIZE,
        "sha256": hashlib.sha256(data).hexdigest(),
        "chunks": hs,
        "shingle_size": SHINGLE_SIZE,
    }


def partial_match(text: str, chunk_hashes_set: set[str], *, min_hits: int = DEFAULT_MIN_CHUNKS) -> int:
    """Return number of matching chunks when scanning extracted text (re-chunked as UTF-8 bytes)."""
    if not text or not chunk_hashes_set:
        return 0
    hits = 0
    raw = text.encode("utf-8", errors="ignore")
    for h in chunk_hashes(raw):
        if h in chunk_hashes_set:
            hits += 1
    return hits


def _line_hits(text: str, chunk_set: set[str]) -> int:
    hits = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        h = hashlib.sha256(line.encode("utf-8", errors="ignore")).hexdigest()
        if h in chunk_set:
            hits += 1
    return hits


def _shingle_hits(text: str, chunk_set: set[str]) -> int:
    raw = text.encode("utf-8", errors="ignore")
    hits = 0
    for h in shingle_hashes(raw):
        if h in chunk_set:
            hits += 1
    return hits


def match_document(text: str, index: dict, min_ratio: float = 0.15) -> bool:
    chunks = set(index.get("chunks") or [])
    if not chunks:
        return False
    hits = partial_match(text, chunks) + _shingle_hits(text, chunks) + _line_hits(text, chunks)
    need = MIN_SHINGLE_HITS
    if len(text.encode("utf-8", errors="ignore")) >= CHUNK_SIZE:
        need = max(need, DEFAULT_MIN_CHUNKS, int(len(chunks) * min_ratio))
    return hits >= need