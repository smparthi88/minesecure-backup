"""Ransomware encryption behaviours, simulated with AES-CTR on our own data.
No malware is used; only the observable effect on file bytes is reproduced.
Realism: every family appends a random-length footer (encrypted key blob /
marker, 0-1024 B) as real families do, and intermittent schemes draw their
on/skip sizes at random, so size and stride are not fixed shortcuts."""
import base64
import os
import random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _ctr(data):
    enc = Cipher(algorithms.AES(os.urandom(32)), modes.CTR(os.urandom(16))).encryptor()
    return enc.update(data) + enc.finalize()


def _footer():
    return os.urandom(random.choice([0, 0, 64, 256, 512, 1024]))


def full(d):
    return _ctr(d) + _footer()


def intermittent(d):          # skip-step: encrypt `on` bytes every `step`
    on = random.choice([256, 512, 1024]); step = random.choice([2048, 4096, 8192, 16384])
    b = bytearray(d)
    for i in range(0, len(b), step):
        b[i:i + on] = _ctr(bytes(b[i:i + on]))
    return bytes(b) + _footer()


def stripe16(d):              # fine-grained striping (every other 16 B)
    b = bytearray(d)
    for i in range(0, len(b), 32):
        b[i:i + 16] = _ctr(bytes(b[i:i + 16]))
    return bytes(b) + _footer()


def header(d):                # header-only encryption
    n = random.choice([1024, 4096, 16384])
    return _ctr(d[:n]) + d[n:] + _footer()


def b64(d):                   # ciphertext re-encoded as base64 (entropy ~6 bits)
    return base64.b64encode(_ctr(d) + _footer())


ATTACKS = {"full": full, "intermittent": intermittent, "stripe16": stripe16, "header": header, "base64": b64}
