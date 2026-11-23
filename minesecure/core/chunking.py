"""Chunking strategies: content-defined (FastCDC), fixed-size, and whole-file."""
import hashlib
from .gearcdc import chunks as _gear_chunks

MIN, AVG, MAX = 2048, 8192, 65536


def cdc_chunks(data: bytes, avg=AVG):
    return _gear_chunks(data) if data else []


def fixed_chunks(data: bytes, size=AVG):
    return [data[i:i + size] for i in range(0, len(data), size)] if data else []


def file_chunk(data: bytes):
    return [data] if data else []


def fp(chunk: bytes) -> bytes:
    """Chunk fingerprint (SHA-256)."""
    return hashlib.sha256(chunk).digest()
