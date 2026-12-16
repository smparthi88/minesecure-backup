"""Additional ransomware behaviours for the v2 study (simulated on our own data,
AES-CTR, no malware). They target the weaknesses reported in v1:

  compress_encrypt  compress then encrypt -> the encrypted file is SMALLER
                    than the original (the v1 simulator never shrank files)
  base32 / hex /    ciphertext re-encoded with lower-entropy alphabets
  ascii85           (hex ~4 bits/byte, base32 ~5, ascii85 ~6.4)
  sparse            very sparse intermittent encryption (128-256 B every
                    32-64 KB): low novelty, low windowed entropy

damage(p) encrypts a fraction p of the file in 512-byte blocks at random
positions, never touching the first block (so the header stays intact): the
attacker's best case for evading detection at a given amount of damage.
"""
import base64
import os
import random
import zlib

from attacks import ATTACKS as V1, _ctr, _footer


def compress_encrypt(d):
    return _ctr(zlib.compress(d, 9)) + _footer()


def b32(d):
    return base64.b32encode(_ctr(d) + _footer())


def hexenc(d):
    return (_ctr(d) + _footer()).hex().encode()


def a85(d):
    return base64.a85encode(_ctr(d) + _footer())


def sparse(d):
    on = random.choice([128, 256]); step = random.choice([32768, 65536])
    b = bytearray(d)
    for i in range(0, len(b), step):
        b[i:i + on] = _ctr(bytes(b[i:i + on]))
    return bytes(b) + _footer()


NEW = {"compress_encrypt": compress_encrypt, "base32": b32, "hex": hexenc, "ascii85": a85, "sparse": sparse}
ALL = {**V1, **NEW}
DAMAGE_LEVELS = [0.01, 0.02, 0.05, 0.10, 0.25, 0.50, 1.00]


def damage(d, p, block=512):
    """Encrypt round(p * n) of the n 512-B blocks after the first one (>= 1).
    Returns (bytes, fraction of file bytes actually encrypted). No footer, so
    size and header are unchanged: only the encrypted region differs."""
    n = (len(d) - 1) // block            # blocks after the first
    if n <= 0:
        return None, 0.0
    k = max(1, round(p * n))
    idx = random.sample(range(1, n + 1), k)
    b = bytearray(d); enc = 0
    for i in idx:
        s = i * block; seg = bytes(b[s:s + block]); b[s:s + len(seg)] = _ctr(seg); enc += len(seg)
    return bytes(b), enc / len(d)
