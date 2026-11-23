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


def _ent(counts, n):
    p = counts[counts > 0] / n
    return float(-(p * np.log2(p)).sum())


def chunk_sketch(c: bytes):
    a = np.frombuffer(c, dtype=np.uint8); n = len(a)
    if n == 0:
        return (0.0, 0.0, 0.0, 0.0)
    counts = np.bincount(a, minlength=256); e = _ent(counts, n)
    nw = n // 512
    if nw:
        w = a[:nw * 512].reshape(nw, 512).astype(np.int64) + (np.arange(nw) * 256)[:, None]
        wc = np.bincount(w.ravel(), minlength=nw * 256).reshape(nw, 256) / 512.0
        with np.errstate(divide="ignore", invalid="ignore"):
            we = -np.nansum(np.where(wc > 0, wc * np.log2(wc), 0.0), axis=1)
        hf = float((we > 7.4).mean())
    else:
        hf = 1.0 if e > 7.4 else 0.0
    exp = n / 256
    chi = float(np.log10(1 + ((counts - exp) ** 2 / exp).sum() / 255))
    q = lambda x, s: round(round(x / s) * s, 3)
    return (q(e, 0.1), q(hf, 0.05), q(float(B64[a].mean()), 0.05), q(chi, 0.05))
