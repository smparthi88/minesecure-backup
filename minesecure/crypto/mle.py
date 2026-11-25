"""Server-aided message-locked encryption (DupLESS-style).

The chunk key is derived through an RSA-based oblivious PRF run with a key
server: the client blinds H(chunk), the key server signs it without learning
the hash, the client unblinds and hashes the signature into an AES key.
This resists the offline brute-force attack on plain convergent encryption,
because nobody can derive a key without querying the (rate-limited) key server.
Encryption is deterministic (AES-GCM, nonce derived from the key) so equal
plaintext chunks give equal ciphertexts and can still be deduplicated.
"""
import hashlib
import secrets
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:  # GMP arithmetic is ~3-5x faster than Python ints; output is identical
    import gmpy2
    _mpz, _powmod, _invert = gmpy2.mpz, gmpy2.powmod, gmpy2.invert
except ImportError:  # pragma: no cover
    _mpz = int
    _powmod = pow
    def _invert(a, n):
        return pow(a, -1, n)


class KeyServer:
    """RSA blind-signature key server.

    Speed-ups (v2): Chinese-Remainder-Theorem signing with the private primes,
    GMP modular arithmetic, and a batch endpoint so a client sends all the new
    chunks of a file in one request. The signature x^d mod n is unique, so the
    keys are byte-identical to the plain version and deduplication is unchanged.
    """

    def __init__(self, bits=2048, crt=True):
        k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        nums = k.private_numbers()
        self.n, self.e, self._d = nums.public_numbers.n, nums.public_numbers.e, nums.d
        self._p, self._q = _mpz(nums.p), _mpz(nums.q)
        self._dp, self._dq, self._qinv = _mpz(nums.dmp1), _mpz(nums.dmq1), _mpz(nums.iqmp)
        self._nz, self._dz = _mpz(self.n), _mpz(self._d)
        self.crt = crt
        self.queries = 0   # rate-limiting hook: counts signed values
        self.requests = 0  # number of round-trips

    def public(self):
        return self.n, self.e

    def _sign(self, x):
        x = _mpz(x)
        if not self.crt:
            return _powmod(x, self._dz, self._nz)
        m1 = _powmod(x % self._p, self._dp, self._p)
        m2 = _powmod(x % self._q, self._dq, self._q)
        h = (self._qinv * (m1 - m2)) % self._p
        return m2 + h * self._q

    def sign_blinded(self, x: int) -> int:
        self.queries += 1; self.requests += 1
        return int(self._sign(x))

    def sign_blinded_batch(self, xs):
        self.queries += len(xs); self.requests += 1
        return [int(self._sign(x)) for x in xs]


class MLEClient:
    def __init__(self, server: KeyServer):
        self.server = server
        self.n, self.e = server.public()
        self._cache = {}

    def _h2int(self, h: bytes) -> int:
        return int.from_bytes(hashlib.sha512(h).digest() * 4, "big") % self.n

    def _blind(self, fingerprint):
        n = _mpz(self.n)
        m = _mpz(self._h2int(fingerprint))
        while True:
            r = _mpz(secrets.randbelow(self.n - 2) + 2)
            try:
                r_inv = _invert(r, n)
                break
            except (ValueError, ZeroDivisionError):
                continue
        return m, r_inv, int((m * _powmod(r, self.e, n)) % n)

    def _finish(self, fingerprint, m, r_inv, signed):
        n = _mpz(self.n)
        s = (_mpz(signed) * r_inv) % n
        assert _powmod(s, self.e, n) == m, "key-server signature invalid"
        key = hashlib.sha256(int(s).to_bytes((self.n.bit_length() + 7) // 8, "big")).digest()
        self._cache[fingerprint] = key
        return key

    def key_for(self, fingerprint: bytes) -> bytes:
        if fingerprint in self._cache:
            return self._cache[fingerprint]
        m, r_inv, b = self._blind(fingerprint)
        return self._finish(fingerprint, m, r_inv, self.server.sign_blinded(b))

    def keys_for(self, fingerprints):
        """Keys for many chunks with ONE key-server request for the uncached ones."""
        todo = list(dict.fromkeys(f for f in fingerprints if f not in self._cache))
        if todo:
            bl = [self._blind(f) for f in todo]
            signed = self.server.sign_blinded_batch([b for _, _, b in bl])
            for f, (m, r_inv, _), sg in zip(todo, bl, signed):
                self._finish(f, m, r_inv, sg)
        return [self._cache[f] for f in fingerprints]

    @staticmethod
    def encrypt(key: bytes, chunk: bytes) -> bytes:
        nonce = hashlib.sha256(b"nonce" + key).digest()[:12]
        return AESGCM(key).encrypt(nonce, chunk, None)

    @staticmethod
    def decrypt(key: bytes, ct: bytes) -> bytes:
        nonce = hashlib.sha256(b"nonce" + key).digest()[:12]
        return AESGCM(key).decrypt(nonce, ct, None)
