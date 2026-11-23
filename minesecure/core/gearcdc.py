"""Content-defined chunking with a numpy gear rolling hash (FastCDC-style
normalised chunking, min 2 KB / avg 8 KB / max 64 KB). Identical to the
live agent so lab and live data share chunk boundaries."""
import numpy as np
_G = np.random.default_rng(20261121).integers(0, 2**63, 256, dtype=np.uint64) * np.uint64(2) + np.uint64(1)
MIN, AVG, MAX = 2048, 8192, 65536
BITS_S, BITS_L = 15, 11          # normalized chunking (FastCDC level 2)
BLOCK = 4 * 1024 * 1024

def _fp(a):
    g = _G[a]; fp = g.copy()
    for k in range(1, 64):
        fp[k:] += g[:-k] << np.uint64(k)
    return fp

def boundaries(data):
    a = np.frombuffer(data, np.uint8); n = len(a)
    cs, cl = [], []
    for s in range(0, n, BLOCK):
        lo = max(0, s - 63); fp = _fp(a[lo:s + BLOCK])[s - lo:]
        top = fp >> np.uint64(64 - BITS_S)
        cs.append(np.nonzero(top == 0)[0] + s)
        cl.append(np.nonzero((fp >> np.uint64(64 - BITS_L)) == 0)[0] + s)
    cs = np.concatenate(cs) if cs else np.array([], int); cl = np.concatenate(cl) if cl else np.array([], int)
    out, pos = [], 0
    while pos < n:
        if n - pos <= MIN:
            out.append(n); break
        i = np.searchsorted(cs, pos + MIN)
        if i < len(cs) and cs[i] < min(pos + AVG, n):
            end = int(cs[i]) + 1
        else:
            j = np.searchsorted(cl, pos + AVG)
            end = int(cl[j]) + 1 if j < len(cl) and cl[j] < min(pos + MAX, n) else min(pos + MAX, n)
        out.append(end); pos = end
    return out

def chunks(data):
    b, p, r = boundaries(data), 0, []
    for e in b:
        r.append(data[p:e]); p = e
    return r
