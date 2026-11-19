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


class KeyServer:
    def __init__(self, bits=2048):
        k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        nums = k.private_numbers()
        self.n, self.e, self._d = nums.public_numbers.n, nums.public_numbers.e, nums.d
        self.queries = 0  # rate-limiting hook

    def public(self):
        return self.n, self.e

    def sign_blinded(self, x: int) -> int:
        self.queries += 1
        return pow(x, self._d, self.n)


class MLEClient:
    def __init__(self, server: KeyServer):
        self.server = server
        self.n, self.e = server.public()
        self._cache = {}

    def _h2int(self, h: bytes) -> int:
        return int.from_bytes(hashlib.sha512(h).digest() * 4, "big") % self.n

    def key_for(self, fingerprint: bytes) -> bytes:
        if fingerprint in self._cache:
            return self._cache[fingerprint]
        m = self._h2int(fingerprint)
        while True:
            r = secrets.randbelow(self.n - 2) + 2
            try:
                r_inv = pow(r, -1, self.n)
                break
            except ValueError:
                continue
        blinded = (m * pow(r, self.e, self.n)) % self.n
        s = (self.server.sign_blinded(blinded) * r_inv) % self.n
        assert pow(s, self.e, self.n) == m, "key-server signature invalid"
        key = hashlib.sha256(s.to_bytes((self.n.bit_length() + 7) // 8, "big")).digest()
        self._cache[fingerprint] = key
        return key

    @staticmethod
    def encrypt(key: bytes, chunk: bytes) -> bytes:
        nonce = hashlib.sha256(b"nonce" + key).digest()[:12]
        return AESGCM(key).encrypt(nonce, chunk, None)

    @staticmethod
    def decrypt(key: bytes, ct: bytes) -> bytes:
        nonce = hashlib.sha256(b"nonce" + key).digest()[:12]
        return AESGCM(key).decrypt(nonce, ct, None)
