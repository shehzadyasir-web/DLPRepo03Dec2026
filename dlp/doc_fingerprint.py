"""Document fingerprinting with partial (chunk) match."""
from __future__ import annotations

import hashlib
from typing import Iterable

CHUNK_SIZE = 4096
CHUNK_STEP = 512
DEFAULT_MIN_CHUNKS = 2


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


def index_from_bytes(data: bytes) -> dict:
    hs = chunk_hashes(data)
    return {"version": 1, "chunk_size": CHUNK_SIZE, "sha256": hashlib.sha256(data).hexdigest(), "chunks": hs}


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


def match_document(text: str, index: dict, min_ratio: float = 0.15) -> bool:
    chunks = set(index.get("chunks") or [])
    if not chunks:
        return False
    hits = partial_match(text, chunks)
    need = max(DEFAULT_MIN_CHUNKS, int(len(chunks) * min_ratio))
    if len(chunks) < DEFAULT_MIN_CHUNKS:
        need = 1
    return hits >= min(need, len(chunks))