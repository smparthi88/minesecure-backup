"""MineSecure live data agent (privacy-preserving).

Watches the folders you choose and records how files change over time.
FILE CONTENTS NEVER LEAVE THIS LAPTOP. Only these are saved:
  * file identity  -> keyed hash (HMAC) of the path, plus the extension
  * time, size
  * chunk fingerprints -> keyed hash (HMAC, 8 bytes), so they cannot be
    matched against known files by anyone without this laptop's secret key
  * per-chunk statistics (entropy etc., rounded) - numbers only
  * header -> keyed hash of the first 4 bytes (equality only)
It also simulates ransomware IN MEMORY on a few sampled files (never written
to disk) to produce labelled attack examples from your own data.

Output: Documents/MineSecure_Data/{changes.jsonl, attacks.jsonl, agent.log}
"""
import base64
import hashlib
import hmac
import json
import os
import random
import secrets
import sys
import time
from pathlib import Path

import numpy as np

VERSION = "1.3"
SCAN_EVERY_SEC = 300            # scan every 5 minutes
MAX_FILE = 30 * 1024 * 1024     # skip files > 30 MB
ATTACK_SAMPLES_PER_DAY = 40     # in-memory ransomware simulations per day
SKIP_DIRS = {".git", "node_modules", "__pycache__", "$recycle.bin", "appdata", ".venv", "venv"}
SKIP_PREFIX = ("~$", ".~", "~")
SKIP_EXT = {".tmp", ".lnk", ".ini", ".log", ".crdownload", ".part", ".lock"}

OUT = Path.home() / "Documents" / "MineSecure_Data"
CFG = OUT / "config.json"
STATE = OUT / "state.json"


# ---------------------------------------------------------------- features
B64 = np.zeros(256, dtype=bool)
for ch in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=":
    B64[ch] = True


def _ent(counts, n):
    p = counts[counts > 0] / n
    return float(-(p * np.log2(p)).sum())


def sketch(c):
    a = np.frombuffer(c, dtype=np.uint8); n = len(a)
    if n == 0:
        return [0.0, 0.0, 0.0, 0.0]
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
    return [q(e, 0.1), q(hf, 0.05), q(float(B64[a].mean()), 0.05), q(chi, 0.05)]


# ---------------------------------------------------------------- content-defined chunking (numpy gear hash, no compiled deps)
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

def chunks_of(data):
    b, p, r = boundaries(data), 0, []
    for e in b:
        r.append(data[p:e]); p = e
    return r


def describe(data, key):
    chunks = chunks_of(data) if data else []
    return dict(size=len(data),
                fps=[hmac.new(key, c, hashlib.sha256).hexdigest()[:16] for c in chunks],
                lens=[len(c) for c in chunks],
                sk=[sketch(c) for c in chunks],
                hdr=hmac.new(key, data[:4], hashlib.sha256).hexdigest()[:8])


# ---------------------------------------------------------------- in-memory attacks
def _xor(d):
    """One-time-pad with OS randomness: statistically identical to AES-CTR
    ciphertext. Memory only; nothing is written to disk."""
    if not d:
        return d
    return (np.frombuffer(d, np.uint8) ^ np.frombuffer(os.urandom(len(d)), np.uint8)).tobytes()


def _footer():
    return os.urandom(random.choice([0, 0, 64, 256, 512, 1024]))


def atk_full(d): return _xor(d) + _footer()
def atk_header(d):
    n = random.choice([1024, 4096, 16384]); return _xor(d[:n]) + d[n:] + _footer()
def atk_b64(d): return base64.b64encode(_xor(d) + _footer())
def atk_intermittent(d):
    on, st = random.choice([256, 512, 1024]), random.choice([2048, 4096, 8192, 16384]); b = bytearray(d)
    for i in range(0, len(b), st):
        b[i:i + on] = _xor(bytes(b[i:i + on]))
    return bytes(b) + _footer()
def atk_stripe(d):
    b = bytearray(d)
    for i in range(0, len(b), 32):
        b[i:i + 16] = _xor(bytes(b[i:i + 16]))
    return bytes(b) + _footer()


ATTACKS = {"full": atk_full, "intermittent": atk_intermittent, "stripe16": atk_stripe, "header": atk_header, "base64": atk_b64}


# ---------------------------------------------------------------- agent
def log(msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line)
    with open(OUT / "agent.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def choose_folders():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
        root = tk.Tk(); root.withdraw()
        messagebox.showinfo("MineSecure Agent", "Choose the folders to monitor (e.g. your work Documents).\n"
                            "Press Cancel when you have added all folders.\n\nFile contents never leave this laptop.")
        folders = []
        while True:
            d = filedialog.askdirectory(title=f"Folder #{len(folders) + 1} to monitor (Cancel = done)")
            if not d:
                break
            folders.append(d)
        root.destroy()
        return folders
    except Exception:
        print("Enter folder paths to monitor, one per line, blank line to finish:")
        out = []
        while True:
            s = input("> ").strip().strip('"')
            if not s:
                return out
            out.append(s)


def norm(p):
    return os.path.normcase(os.path.normpath(os.path.abspath(p)))


def clean_folders(folders):
    """Normalise paths and drop folders that are inside another chosen folder."""
    fs = sorted({norm(f) for f in folders if os.path.isdir(f)}, key=len)
    keep = []
    for f in fs:
        if not any(f == k or f.startswith(k.rstrip(os.sep) + os.sep) for k in keep):
            keep.append(f)
    return keep


def load_cfg():
    OUT.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(CFG.read_text(encoding="utf-8")) if CFG.exists() else None
    if cfg is None or "--choose" in sys.argv:
        folders = choose_folders()
        if not folders:
            sys.exit("No folders chosen.")
        cfg = cfg or dict(key=secrets.token_hex(32), device=secrets.token_hex(4))
        cfg["folders"] = folders
    before = list(cfg["folders"])
    cfg["folders"] = clean_folders(cfg["folders"]); cfg["version"] = VERSION
    if len(cfg["folders"]) < len(before):
        print(f"Removed {len(before) - len(cfg['folders'])} folder(s) already inside another chosen folder.")
    CFG.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    for f in cfg["folders"]:
        print("  monitoring:", f)
    return cfg


def walk(folders):
    own = norm(OUT)  # never record the agent's own output folder
    for base in folders:
        for root, dirs, files in os.walk(base):
            if norm(root) == own or norm(root).startswith(own + os.sep):
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith(".")
                       and norm(os.path.join(root, d)) != own]
            for f in files:
                if f.startswith(SKIP_PREFIX) or os.path.splitext(f)[1].lower() in SKIP_EXT:
                    continue
                yield os.path.join(root, f)


def scan(cfg, state, key, out_changes, out_attacks, quota):
    seen = set(); n_ev = 0
    for p in walk(cfg["folders"]):
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_size == 0 or st.st_size > MAX_FILE:
            continue
        fid = hmac.new(key, norm(p).encode("utf-8", "ignore"), hashlib.sha256).hexdigest()[:16]
        if fid in seen:
            continue
        seen.add(fid)
        sig = [st.st_mtime_ns, st.st_size]
        old = state.get(fid)
        if old and old["sig"] == sig:
            continue
        try:
            with open(p, "rb") as fh:
                data = fh.read()
        except OSError:
            continue  # file open/locked by another program; try next scan
        d = describe(data, key)
        ev = dict(t=int(time.time()), dev=cfg["device"], fid=fid, ext=os.path.splitext(p)[1].lower()[:8],
                  kind="new" if not old else "modify", **d)
        out_changes.write(json.dumps(ev, separators=(",", ":")) + "\n"); n_ev += 1
        if n_ev % 100 == 0:
            out_changes.flush(); print(f"  ... {n_ev} files processed", flush=True)
        state[fid] = dict(sig=sig)
        # simulate an attack on the PREVIOUS-version scenario: attack the current bytes in memory
        if quota[0] > 0 and random.random() < 0.25:
            name = random.choice(list(ATTACKS))
            a = describe(ATTACKS[name](data), key)
            out_attacks.write(json.dumps(dict(t=ev["t"], dev=cfg["device"], fid=fid, ext=ev["ext"], attack=name,
                                              base=d, attacked=a), separators=(",", ":")) + "\n")
            quota[0] -= 1
    for fid in [f for f in state if f not in seen]:
        out_changes.write(json.dumps(dict(t=int(time.time()), dev=cfg["device"], fid=fid, kind="delete")) + "\n")
        del state[fid]; n_ev += 1
    return n_ev


def main():
    cfg = load_cfg(); key = bytes.fromhex(cfg["key"])
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    log(f"agent {VERSION} started; monitoring {len(cfg['folders'])} folder(s); output {OUT}")
    quota, day = [ATTACK_SAMPLES_PER_DAY], time.strftime("%Y-%m-%d")
    while True:
        if time.strftime("%Y-%m-%d") != day:
            quota, day = [ATTACK_SAMPLES_PER_DAY], time.strftime("%Y-%m-%d")
        t0 = time.time()
        with open(OUT / "changes.jsonl", "a", encoding="utf-8") as oc, open(OUT / "attacks.jsonl", "a", encoding="utf-8") as oa:
            n = scan(cfg, state, key, oc, oa, quota)
        STATE.write_text(json.dumps(state))
        log(f"scan done: {n} events, {len(state)} files tracked, {time.time() - t0:.1f}s")
        if "--once" in sys.argv:
            break
        time.sleep(SCAN_EVERY_SEC)


if __name__ == "__main__":
    main()
