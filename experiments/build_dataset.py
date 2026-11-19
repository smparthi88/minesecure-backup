"""Extract real versioned snapshots from git histories.

For each repo, take N evenly spaced commits on the first-parent history and
record {path: blob} for each snapshot. Blob contents are cached once.
Usage: python -I experiments/build_dataset.py <data_dir> <out.pkl>
"""
import pickle
import subprocess
import sys
from pathlib import Path

REPOS = {
    # repo dir: (path filter or None, n_snapshots)
    "flask": (None, 40),
    "requests": (None, 40),
    "jekyll": (None, 40),
    "pydocx": (None, 40),
    "pandoc": (("docx", "pptx", "odt", "xlsx", "epub", "png", "jpg", "md", "txt"), 60),
}
MAX_SIZE = 2_000_000


def git(repo, *args, text=True):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=text, check=True).stdout


def main(data_dir, out):
    data_dir = Path(data_dir)
    result = {"snapshots": {}, "blobs": {}, "commits": {}}
    for name, (exts, n) in REPOS.items():
        repo = data_dir / name
        log = git(repo, "log", "--first-parent", "--reverse", "--format=%H %ct").split("\n")
        log = [l.split() for l in log if l.strip()]
        idx = [round(i * (len(log) - 1) / (n - 1)) for i in range(n)]
        snaps = []
        need = set()
        for i in idx:
            c, t = log[i]
            files = {}
            for line in git(repo, "ls-tree", "-r", "-l", c).splitlines():
                meta, path = line.split("\t", 1)
                _, typ, sha, size = meta.split()
                if typ != "blob" or size == "-" or int(size) > MAX_SIZE or int(size) == 0:
                    continue
                if exts and not path.lower().endswith(exts):
                    continue
                files[path] = sha
                need.add(sha)
            snaps.append((c, int(t), files))
        # batch-read blobs
        need -= result["blobs"].keys()
        p = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        for sha in need:
            p.stdin.write((sha + "\n").encode()); p.stdin.flush()
            hdr = p.stdout.readline().split()
            size = int(hdr[2])
            result["blobs"][sha] = p.stdout.read(size)
            p.stdout.read(1)
        p.stdin.close(); p.wait()
        result["snapshots"][name] = snaps
        # full commit activity log (time, lines changed) for the trigger study
        act = []
        for blk in git(repo, "log", "--first-parent", "--reverse", "--numstat", "--format=%x01%ct").split("\x01")[1:]:
            lines = blk.strip().splitlines()
            t = int(lines[0]); mass = 0
            for l in lines[1:]:
                if l.count("\t") < 2:
                    continue
                a, d, *_ = l.split("\t")
                mass += (int(a) + int(d)) * 40 if a != "-" else 20000  # ~40 B/line; binary ~20 KB
            act.append((t, mass))
        result["commits"][name] = act
        nfiles = sum(len(s[2]) for s in snaps)
        print(f"{name}: {len(log)} commits, {n} snapshots, {nfiles} file-versions, {len(act)} activity records")
    print("unique blobs:", len(result["blobs"]), "MB:", sum(map(len, result["blobs"].values())) / 1e6)
    pickle.dump(result, open(out, "wb"))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
