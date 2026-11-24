"""External (out-of-distribution) test on NapierOne original office/PDF files.

The model and threshold are the FROZEN ones (results/frozen_config.json),
trained on the git-history train split only; nothing is re-tuned here.

Transitions evaluated per NapierOne file f (doc, docx, xls, xlsx, ppt, pptx, pdf):
  * benign  "overwrite": the user replaces f with another real file of the same
             type (hard benign case: almost all chunks new, header unchanged);
  * attack  f -> family(f) for each of the 5 encryption behaviours.
Usage: python -I experiments/external_napierone.py <napierone_dir>
"""
import json
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from minesecure.mining.detector import transition_features, baseline_entropy, baseline_entropy_delta
from run_all import make_manifest
from attacks import ATTACKS
from protocol import fit, score, metrics, bootstrap_ci, load_or_build

MAX = 8_000_000


def work(args):
    i, f, g = args
    import random; random.seed(i)
    a_bytes = Path(f).read_bytes()[:MAX]; b_bytes = Path(g).read_bytes()[:MAX]
    ext = Path(f).suffix.lower()
    a = make_manifest(f, 0, a_bytes); b = make_manifest(g, 1, b_bytes)
    rows = [dict(file=Path(f).name, ext=ext, label=0, attack="benign", hiext=ext in (".docx", ".xlsx", ".pptx", ".pdf"),
                 feat=transition_features(a, b), b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b))]
    for name, fn in ATTACKS.items():
        c = make_manifest(f, 1, fn(a_bytes))
        rows.append(dict(file=Path(f).name, ext=ext, label=1, attack=name, hiext=ext in (".docx", ".xlsx", ".pptx", ".pdf"),
                         feat=transition_features(a, c), b_ent=baseline_entropy(c), b_dent=baseline_entropy_delta(a, c)))
    return rows


def main(ndir):
    files = sorted(p for p in Path(ndir).iterdir() if p.is_file())
    by = {}
    for p in files:
        by.setdefault(p.suffix.lower(), []).append(str(p))
    jobs = []
    for ext, fs in by.items():
        for k, f in enumerate(fs):
            jobs.append((len(jobs), f, fs[(k + 1) % len(fs)]))
    with Pool() as pool:
        rows = [r for rs in pool.imap_unordered(work, jobs, chunksize=4) for r in rs]
    df = pd.DataFrame(rows); df.to_pickle(ROOT / "results" / "external_napierone.pkl")
    cfg = json.loads((ROOT / "results" / "frozen_config.json").read_text())
    import pickle
    from run_all import MCache
    tr = load_or_build(None, None, "train")
    cols = cfg["columns"]; m = fit(cfg["model"], np.stack(tr.feat.values)[:, cols], tr.label.values)
    s = score(m, cfg["model"], np.stack(df.feat.values)[:, cols]); pred = s > cfg["threshold"]
    out = dict(n_files=len(jobs), n_benign=int((df.label == 0).sum()), n_attack=int(df.label.sum()))
    for name, p in [("ours", pred), ("baseline_entropy_gt_7.5", df.b_ent.values), ("baseline_entropy_delta_gt_1", df.b_dent.values)]:
        out[name] = dict(point=metrics(df, p), ci95=bootstrap_ci(df, p))
    per = []
    for ext, g in df.assign(p=pred).groupby("ext"):
        per.append(dict(ext=ext, benign_FPR=g[g.label == 0].p.mean(), recall=g[g.label == 1].p.mean(),
                        **{f"recall_{a}": g[g.attack == a].p.mean() for a in ATTACKS}))
    out["per_type"] = per
    (ROOT / "results" / "external_napierone.json").write_text(json.dumps(out, indent=2, default=float))
    for k in ["ours", "baseline_entropy_gt_7.5", "baseline_entropy_delta_gt_1"]:
        print(k, {kk: round(v, 4) for kk, v in out[k]["point"].items()})
    print(pd.DataFrame(per).round(3).to_string())


if __name__ == "__main__":
    main(sys.argv[1])
