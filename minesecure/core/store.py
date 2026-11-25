"""Encrypted, deduplicated, versioned backup store.

Client side: chunk -> fingerprint -> server-aided MLE key -> deterministic AES-GCM.
Server side: stores ciphertext chunks by tag = SHA-256(ciphertext), keeps one
manifest per (file, version), and sees per-chunk *sketches* (quantised entropy
features) that the client attaches. The server never sees plaintext.
"""
import hashlib
from dataclasses import dataclass, field
from .chunking import cdc_chunks, fp
from ..mining.sketch import chunk_sketch


@dataclass
class Manifest:
    path: str
    version: int
    size: int
    tags: list            # ciphertext tags, in order
    lengths: list         # plaintext chunk lengths
    sketches: list        # per-chunk feature sketches
    header: bytes = b""   # first 4 bytes class (magic) -- coarse, client-side
    keys: list = field(default_factory=list, repr=False)  # client-held only


class BackupStore:
    def __init__(self, mle_client, chunker=cdc_chunks, encrypt=True):
        self.mle = mle_client
        self.chunker = chunker
        self.encrypt = encrypt
        self.chunks = {}          # tag -> ciphertext
        self.manifests = {}       # (path, version) -> Manifest
        self.bytes_in = 0
        self.bytes_stored = 0

    def put(self, path, version, data: bytes):
        tags, lens, sks, keys = [], [], [], []
        chunks = self.chunker(data)
        # one batched key-server request per file (only for chunks not yet keyed)
        allkeys = self.mle.keys_for([fp(c) for c in chunks]) if self.encrypt else [None] * len(chunks)
        for c, k in zip(chunks, allkeys):
            if self.encrypt:
                ct = self.mle.encrypt(k, c)
            else:
                k, ct = None, c
            tag = hashlib.sha256(ct).digest()
            if tag not in self.chunks:
                self.chunks[tag] = ct
                self.bytes_stored += len(ct)
            tags.append(tag); lens.append(len(c)); sks.append(chunk_sketch(c)); keys.append(k)
        self.bytes_in += len(data)
        m = Manifest(path, version, len(data), tags, lens, sks, data[:4], keys)
        self.manifests[(path, version)] = m
        return m

    def get(self, path, version) -> bytes:
        m = self.manifests[(path, version)]
        if not self.encrypt:
            return b"".join(self.chunks[t] for t in m.tags)
        return b"".join(self.mle.decrypt(k, self.chunks[t]) for k, t in zip(m.keys, m.tags))
