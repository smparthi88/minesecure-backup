"""Per-chunk statistical sketch, computed client-side before encryption.

Only coarse, quantised statistics leave the client (entropy to 0.1 bit,
fractions to 0.05), so the sketch reveals the *kind* of content (text-like,
compressed, random) but not the content itself.
"""
import numpy as np

B64 = np.zeros(256, dtype=bool)
for ch in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=":
    B64[ch] = True
WIN = 512


def _entropy(counts, n):
    p = counts[counts > 0] / n
    return float(-(p * np.log2(p)).sum())


def chunk_sketch(c: bytes):
    a = np.frombuffer(c, dtype=np.uint8)
    n = len(a)
    if n == 0:
        return (0.0, 0.0, 0.0, 0.0)
    counts = np.bincount(a, minlength=256)
    ent = _entropy(counts, n)
    # windowed entropy -> catches intermittent (partial) encryption
    hi = 0; nw = 0
    for i in range(0, n - WIN + 1, WIN):
        w = np.bincount(a[i:i + WIN], minlength=256)
        nw += 1
        if _entropy(w, WIN) > 7.4:
            hi += 1
    hi_frac = hi / nw if nw else (1.0 if ent > 7.4 else 0.0)
    b64 = float(B64[a].mean())
    # chi-square uniformity per byte (encrypted ~1, compressed usually >1)
    exp = n / 256
    chi = float(np.log10(1 + ((counts - exp) ** 2 / exp).sum() / 255))  # ~0.3 for random
    q = lambda x, s: round(round(x / s) * s, 3)
    return (q(ent, 0.1), q(hi_frac, 0.05), q(b64, 0.05), q(chi, 0.05))
