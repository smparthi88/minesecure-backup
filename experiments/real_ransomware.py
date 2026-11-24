"""Evaluation on files encrypted by REAL ransomware (NapierOne strain subsets).

Each strain archive holds files that a live ransomware sample encrypted on an
isolated machine; file names keep NapierOne's sequence number and type
(e.g. 0001-docx.docx[.extra-ransom-extension]) so each one is matched to its
original. For every matched pair we build the transition original -> encrypted
and apply the FROZEN model (no re-tuning). Files the ransomware left
byte-identical are reported separately (not counted as attacks).
The archives are only read as data; nothing in them is executed.
Usage: python -I experiments/real_ransomware.py <originals_dir> <strain_zip> [<strain_zip> ...]
"""
import json
import re
import sys
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from minesecure.mining.detector import transition_features, baseline_entropy, baseline_entropy_delta
from run_all import make_manifest
from protocol import fit, score, load_or_build

MAX = 8_000_000
NAME = re.compile(r"^(\d{4})-([a-z]+)\.([a-z]+)", re.I)


def _H(x):
    c = np.bincount(x, minlength=256) / len(x); c = c[c > 0]
    return float(-(c * np.log2(c)).sum())


def ciphertext_changed(org, enc):
    """Ground truth: was the file actually attacked by the ransomware?
    Attacked = it differs from the original AND either (a) at least one
    differing 512-byte window looks like ciphertext (window entropy >= 7.0), or
    (b) the original's 4-byte header/magic was destroyed. A file that is simply
    a different, valid plain document (original mismatch) or was left
    byte-identical / only had a few bytes appended does not count."""
    a = np.frombuffer(org, np.uint8); b = np.frombuffer(enc, np.uint8); n = min(len(a), len(b))
    if len(a) == len(b) and np.array_equal(a, b):
        return False, 0
    nd = 0; cipher = False
    for i in range(0, n, 512):
        wa, wb = a[i:i + 512], b[i:i + 512]
        if not np.array_equal(wa, wb):
            nd += len(wb)
            if len(wb) >= 256 and _H(wb) >= 7.0:
                cipher = True
    for i in range(n, len(b), 512):
        w = b[i:i + 512]; nd += len(w)
        if len(w) >= 256 and _H(w) >= 7.0:
            cipher = True
    header_destroyed = org[:4] != enc[:4]
    return bool(cipher or header_destroyed), nd


def main(orig_dir, zips):
    originals = {p.name.lower(): p for p in Path(orig_dir).iterdir() if p.is_file()}
    cfg = json.loads((ROOT / "results" / "frozen_config.json").read_text())
    tr = load_or_build(None, None, "train"); cols = cfg["columns"]
    model = fit(cfg["model"], np.stack(tr.feat.values)[:, cols], tr.label.values)
    rows, notes = [], {}
    for z in zips:
        strain = Path(z).stem.split("-")[0].upper()
        with zipfile.ZipFile(z) as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            unmatched = 0
            for m in members:
                base = Path(m.filename).name
                mt = NAME.match(base)
                if not mt:
                    unmatched += 1; continue
                key = f"{mt.group(1)}-{mt.group(2)}.{mt.group(3)}".lower()
                if key not in originals:
                    unmatched += 1; continue
                enc = zf.read(m)[:MAX]
                org = originals[key].read_bytes()[:MAX]
                changed, nbytes = ciphertext_changed(org, enc)
                a = make_manifest(key, 0, org); b = make_manifest(key, 1, enc)
                rows.append(dict(strain=strain, file=base, ext="." + mt.group(3).lower(), encrypted=changed,
                                 renamed=base.lower() != key, changed_bytes=nbytes, byte_identical=enc == org, size_ratio=len(enc) / max(len(org), 1),
                                 feat=transition_features(a, b), b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b)))
            notes[strain] = dict(members=len(members), unmatched_or_notes=unmatched)
        print(strain, notes[strain], flush=True)
    df = pd.DataFrame(rows)
    df["ours"] = score(model, cfg["model"], np.stack(df.feat.values)[:, cols]) > cfg["threshold"]
    enc = df[df.encrypted]
    per = []
    for s, g in enc.groupby("strain"):
        per.append(dict(strain=s, encrypted_files=len(g), untouched_files=int((~df[df.strain == s].encrypted).sum()),
                        renamed=float(g.renamed.mean()), median_size_ratio=float(g.size_ratio.median()),
                        recall_ours=float(g.ours.mean()), recall_entropy_gt_7_5=float(g.b_ent.mean()),
                        recall_entropy_delta=float(g.b_dent.mean())))
    per_type = []
    for t, g in enc.groupby("ext"):
        per_type.append(dict(ext=t, n=len(g), recall_ours=float(g.ours.mean()), recall_entropy_gt_7_5=float(g.b_ent.mean()),
                             recall_entropy_delta=float(g.b_dent.mean())))
    out = dict(total_encrypted=int(len(enc)), total_untouched=int((~df.encrypted).sum()),
               recall_ours=float(enc.ours.mean()), recall_entropy_gt_7_5=float(enc.b_ent.mean()),
               recall_entropy_delta=float(enc.b_dent.mean()),
               flagged_untouched=int(df[~df.encrypted].ours.sum()),
               per_strain=per, per_type=per_type, archives=notes, frozen_commit=cfg["code_commit"])
    missed = enc[~enc.ours][["strain", "file", "size_ratio"]]
    out["missed_examples"] = missed.head(30).to_dict("records")
    (ROOT / "results" / "real_ransomware.json").write_text(json.dumps(out, indent=2, default=float))
    print(pd.DataFrame(per).round(3).to_string()); print(pd.DataFrame(per_type).round(3).to_string())
    print({k: out[k] for k in ["total_encrypted", "total_untouched", "recall_ours", "recall_entropy_gt_7_5",
                               "recall_entropy_delta", "flagged_untouched"]})


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
