"""External checks of the frozen v3 detectors (no re-tuning):
  * NapierOne hard benign overwrites (each file replaced by another real file of the same type)
  * stealth versions of the five v1 families on the NapierOne originals
  * files encrypted by seven real ransomware strains (NapierOne subsets)
Note: the real-ransomware files were used as an external test in v1; they
were not used for any v2/v3 design choice, but they are not new data.
Usage: python -I experiments/v2/v3_external.py <napier_originals_dir> <zip> [<zip> ...]
"""
import json
import random
import re
import sys
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "experiments" / "v2")]
from run_all import make_manifest
from protocol import fit, score
from real_ransomware import ciphertext_changed, NAME, MAX
from v2_eval import row, DETECTORS, X_ours
from v3_eval import stealth_apply, load as load3
from attacks import ATTACKS as V1


def models():
    out = {}
    cfg = json.loads((ROOT / "results" / "v3" / "frozen_v3.json").read_text()); tr = load3("train")
    for det, c in cfg["frozen"].items():
        fx = DETECTORS[det]; m = fit(c["model"], fx(tr), tr.label.values)
        out[f"v3/{det}"] = (lambda df, m=m, mm=c["model"], fx=fx: score(m, mm, fx(df)) > c_thr(mm, c), None)
    v1 = json.loads((ROOT / "results" / "frozen_config.json").read_text()); v1tr = pd.read_pickle(ROOT / "results" / "protocol_train.pkl")
    m1 = fit(v1["model"], np.stack(v1tr.feat.values)[:, v1["columns"]], v1tr.label.values)
    out["v1/ours_frozen"] = (lambda df: score(m1, v1["model"], X_ours(df)[:, v1["columns"]]) > v1["threshold"], None)
    return out


def c_thr(mm, c):
    return c["threshold"]


def main(ndir, zips):
    random.seed(7)
    files = sorted(p for p in Path(ndir).iterdir() if p.is_file()); by = {}
    for p in files:
        by.setdefault(p.suffix.lower(), []).append(p)
    rows = []
    for ext, fs in by.items():
        for k, f in enumerate(fs):
            a_b = f.read_bytes()[:MAX]; g = fs[(k + 1) % len(fs)].read_bytes()[:MAX]
            a = make_manifest(f.name, 0, a_b)
            rows.append(row("napier", 1, f.name, "ext", 0, "benign_overwrite", a, make_manifest(f.name, 1, g)))
            for name, fn in V1.items():
                s = stealth_apply(fn, a_b)
                if s is not None:
                    rows.append(row("napier", 1, f.name, "ext", 1, name + "+stealth", a, make_manifest(f.name, 1, s)))
    originals = {p.name.lower(): p for p in files}
    for z in zips:
        strain = Path(z).stem.split("-")[0].upper()
        with zipfile.ZipFile(z) as zf:
            for m in zf.infolist():
                if m.is_dir():
                    continue
                mt = NAME.match(Path(m.filename).name)
                if not mt:
                    continue
                key = f"{mt.group(1)}-{mt.group(2)}.{mt.group(3)}".lower()
                if key not in originals:
                    continue
                enc = zf.read(m)[:MAX]; org = originals[key].read_bytes()[:MAX]
                changed, _ = ciphertext_changed(org, enc)
                if changed:
                    rows.append(row("napier", 1, key, "ext", 1, f"real_{strain}", make_manifest(key, 0, org), make_manifest(key, 1, enc)))
        print(strain, flush=True)
    df = pd.DataFrame(rows); res = {}
    for name, (f, _) in models().items():
        p = f(df); d = df.assign(_p=p)
        real = d[d.attack.str.startswith("real_")]
        res[name] = dict(benign_overwrite_FPR=float(d[d.attack == "benign_overwrite"]._p.mean()), n_benign=int((d.attack == "benign_overwrite").sum()),
                         stealth_recall={a: float(d[d.attack == a + "+stealth"]._p.mean()) for a in V1},
                         real_recall=float(real._p.mean()), n_real=int(len(real)),
                         real_per_strain={s: float(g._p.mean()) for s, g in real.groupby("attack")})
        print(name, json.dumps(res[name], indent=1), flush=True)
    (ROOT / "results" / "v3" / "external_v3.json").write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
