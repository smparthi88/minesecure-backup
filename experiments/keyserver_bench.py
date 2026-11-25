"""Key-server speed-up benchmark (v1 plain RSA vs v2 CRT + GMP + batching).

Same 2048-bit key and same fingerprints for every variant; checks that every
variant produces byte-identical chunk keys, then measures keys per second.
"""
import hashlib, json, sys, time, os
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
import gmpy2
from minesecure.crypto.mle import KeyServer, MLEClient


class PlainServer:
    """v1 behaviour: Python ints, full exponent d, one request per key."""
    def __init__(self, ks): self.n, self.e, self._d, self.queries, self.requests = ks.n, ks.e, ks._d, 0, 0
    def public(self): return self.n, self.e
    def sign_blinded(self, x): self.queries += 1; self.requests += 1; return pow(x, self._d, self.n)


def v1_key(cli, f):  # the exact v1 client path (Python ints)
    import secrets
    n, e = cli.n, cli.e
    m = cli._h2int(f)
    r = secrets.randbelow(n - 2) + 2; r_inv = pow(r, -1, n)
    s = (cli.server.sign_blinded((m * pow(r, e, n)) % n) * r_inv) % n
    assert pow(s, e, n) == m
    return hashlib.sha256(s.to_bytes((n.bit_length() + 7) // 8, "big")).digest()


def _worker_sign(args):
    (p, q, dp, dq, qinv), xs = args
    p, q, dp, dq, qinv = map(gmpy2.mpz, (p, q, dp, dq, qinv))
    out = []
    for x in xs:
        x = gmpy2.mpz(x); m1 = gmpy2.powmod(x % p, dp, p); m2 = gmpy2.powmod(x % q, dq, q)
        out.append(int(m2 + ((qinv * (m1 - m2)) % p) * q))
    return out


def main(N=1000, out="results"):
    fps = [hashlib.sha256(b"chunk%d" % i).digest() for i in range(N)]
    ks = KeyServer()
    res = {"chunks": N, "cores": os.cpu_count()}

    # v1: plain
    c = MLEClient(PlainServer(ks)); t = time.perf_counter(); k1 = [v1_key(c, f) for f in fps]
    res["v1_plain_keys_per_s"] = N / (time.perf_counter() - t); res["v1_requests"] = c.server.requests

    # CRT only (python ints)
    ks.crt = True
    import minesecure.crypto.mle as M
    # v2 per-chunk (CRT + GMP), one request each
    c = MLEClient(ks); ks.requests = 0; t = time.perf_counter(); k2 = [c.key_for(f) for f in fps]
    res["v2_crt_gmp_keys_per_s"] = N / (time.perf_counter() - t); res["v2_single_requests"] = ks.requests

    # v2 batched: one request for all
    c = MLEClient(ks); ks.requests = 0; t = time.perf_counter(); k3 = c.keys_for(fps)
    res["v2_batched_keys_per_s"] = N / (time.perf_counter() - t); res["v2_batched_requests"] = ks.requests

    # server-side signing only, split across cores
    cli = MLEClient(ks); blinded = [cli._blind(f)[2] for f in fps]
    priv = tuple(int(v) for v in (ks._p, ks._q, ks._dp, ks._dq, ks._qinv))
    t = time.perf_counter(); _ = [ks._sign(x) for x in blinded]; res["server_sign_1core_per_s"] = N / (time.perf_counter() - t)
    w = os.cpu_count() or 1; parts = [blinded[i::w] for i in range(w)]
    with ProcessPoolExecutor(w) as ex:
        list(ex.map(_worker_sign, [(priv, parts[0][:2])]))  # warm-up
        t = time.perf_counter(); sigs = list(ex.map(_worker_sign, [(priv, p) for p in parts]))
    res[f"server_sign_{w}core_per_s"] = N / (time.perf_counter() - t)

    res["keys_identical"] = (k1 == k2 == k3)
    res["speedup_client_end_to_end"] = res["v2_batched_keys_per_s"] / res["v1_plain_keys_per_s"]
    Path(out).mkdir(exist_ok=True)
    json.dump(res, open(Path(out) / "keyserver_bench.json", "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 1000)
