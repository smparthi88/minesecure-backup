"""Chunking strategies: content-defined (FastCDC), fixed-size, and whole-file."""
import hashlib
from fastcdc import fastcdc

MIN, AVG, MAX = 2048, 8192, 65536


def cdc_chunks(data: bytes, avg=AVG):
    if not data:
        return []
    return [c.data for c in fastcdc(data, min_size=avg // 4, avg_size=avg, max_size=avg * 8, fat=True)]


def fixed_chunks(data: bytes, size=AVG):
    return [data[i:i + size] for i in range(0, len(data), size)] if data else []


def file_chunk(data: bytes):
    return [data] if data else []


def fp(chunk: bytes) -> bytes:
    """Chunk fingerprint (SHA-256)."""
    return hashlib.sha256(chunk).digest()
