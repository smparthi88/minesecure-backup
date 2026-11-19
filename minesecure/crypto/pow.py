"""Merkle-tree Proof-of-Ownership (Halevi et al. style).

Before the server lets a client claim an already-stored file (client-side
dedup), it challenges the client on random leaves of the file's Merkle tree.
A client that only knows the file hash cannot answer.
"""
import hashlib
import secrets


def _h(b):
    return hashlib.sha256(b).digest()


class MerkleTree:
    def __init__(self, chunks):
        level = [_h(c) for c in chunks] or [_h(b"")]
        self.levels = [level]
        while len(level) > 1:
            if len(level) % 2:
                level = level + [level[-1]]
            level = [_h(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
            self.levels.append(level)

    @property
    def root(self):
        return self.levels[-1][0]

    def proof(self, idx):
        path = []
        for level in self.levels[:-1]:
            lv = level + [level[-1]] if len(level) % 2 else level
            sib = idx ^ 1
            path.append((lv[sib], sib < idx))
            idx //= 2
        return path


def verify(root, leaf_chunk, path):
    h = _h(leaf_chunk)
    for sib, sib_left in path:
        h = _h(sib + h) if sib_left else _h(h + sib)
    return h == root


def challenge(n_leaves, k=4):
    return [secrets.randbelow(n_leaves) for _ in range(min(k, n_leaves))]
