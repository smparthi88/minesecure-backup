"""Agent and research package must produce identical chunks and sketches."""
import os, random, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "agent")]
import minesecure_agent as A
from minesecure.core.chunking import cdc_chunks
from minesecure.mining.sketch import chunk_sketch


def test_same_chunks_and_sketches():
    random.seed(1)
    for n in [0, 100, 3000, 70000, 5_000_000]:
        d = os.urandom(n // 2) + bytes(random.choices(b"abcde \n", k=n - n // 2))
        ca, cb = A.chunks_of(d) if d else [], cdc_chunks(d)
        assert ca == cb and b"".join(cb) == d
        assert all(tuple(A.sketch(c)) == chunk_sketch(c) for c in cb)


if __name__ == "__main__":
    test_same_chunks_and_sketches(); print("consistency OK")
