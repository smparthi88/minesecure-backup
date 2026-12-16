"""v2 study: stronger baselines, new attack families, damage curve.

Same leakage-free design as v1 (experiments/protocol.py):
  build   fresh benchmark: benign transitions of each temporal split plus
          attacks of all 10 families generated with NEW seeds; damage-curve
          attacks on the test split. Stores the 11 change-miner features and
          whole-file features (entropy profile of both versions, sizes).
  select  validation-only choice of learner for every detector:
            ours (11 features)                       trained on 5 v1 families / all 10
            entropy-ML  (file-level entropy stats, in the spirit of Lee et al. [8,9])
            dedup-ratio-ML (per-file novelty + size ratio, per-file analogue of [13])
          writes results/v2/frozen_v2.json  -> commit BEFORE `test`.
  test    one run on the v2 test split; refuses to run twice.
The v1 frozen model (results/frozen_config.json, trained on the v1 training
set) is also scored on the fresh v2 test set, unchanged.
"""
import json
import pickle
import random
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "experiments" / "v2")]
from minesecure.mining.detector import transition_features, _profile
from run_all import make_manifest, MCache, HIGH_ENT_EXT
from protocol import split_range, MODELS, fit, score, threshold_rule, SPLITS
from attacks import ATTACKS as V1
from attacks_v2 import NEW, ALL, DAMAGE_LEVELS, damage

OUT = ROOT / "results" / "v2"; OUT.mkdir(parents=True, exist_ok=True)
FROZEN = OUT / "frozen_v2.json"
N = {"train": 300, "val": 150, "test": 300}
SEED = {"train": 1011, "val": 1022, "test": 1033}
V1F, NEWF, ALLF = list(V1), list(NEW), list(ALL)

# detector -> feature builder over a row (feat = 11 change features, wf = whole-file)
def X_ours(df):    return np.stack(df.feat.values)
def X_entml(df):   # file-level entropy statistics of the new and previous version (no chunk novelty)
    W = np.stack(df.wf.values)                     # [ent,hi,b64,chi]cur, [ent,hi,b64,chi]prev, size_cur, size_prev
    return np.c_[W[:, 0:4], W[:, 4:8], W[:, 0:4] - W[:, 4:8]]
def X_dedup(df):   # per-file dedup ratio and size change only
    F = np.stack(df.feat.values); return F[:, [0, 1]]
DETECTORS = {"ours": X_ours, "entropy_ml": X_entml, "dedup_ratio_ml": X_dedup}
CANDIDATES = ["logreg", "random_forest", "hgb"]


def wf(a, b):
    return _profile(b) + _profile(a) + [float(b.size), float(a.size)]


def row(repo, j, p, split, label, attack, a, b, frac=np.nan):
    return dict(repo=repo, j=j, path=p, split=split, label=label, attack=attack, frac=frac,
                hiext=p.lower().endswith(HIGH_ENT_EXT), feat=transition_features(a, b), wf=wf(a, b))


def build_split(D, mc, split):
    random.seed(SEED[split]); rows = []
    for repo, snaps in D["snapshots"].items():
        js = split_range(len(snaps), split)
        for j in js:
            prev, cur = snaps[j - 1][2], snaps[j][2]
            for p, sha in cur.items():
                if p in prev and prev[p] != sha:
                    rows.append(row(repo, j, p, split, 0, "benign", mc.get(p, j - 1, prev[p]), mc.get(p, j, sha)))
        cands = [(j, p) for j in js for p in snaps[j - 1][2] if p in snaps[j][2]]
        for name, fn in ALL.items():
            for j, p in random.sample(cands, min(N[split], len(cands))):
                sha = snaps[j - 1][2][p]; a = mc.get(p, j - 1, sha)
                rows.append(row(repo, j, p, split, 1, name, a, make_manifest(p, j, fn(D["blobs"][sha]))))
        if split == "test":
            for lv in DAMAGE_LEVELS:
                for j, p in random.sample(cands, min(N[split], len(cands))):
                    sha = snaps[j - 1][2][p]; data, fr = damage(D["blobs"][sha], lv)
                    if data is None:
                        continue
                    rows.append(row(repo, j, p, split, 1, f"damage_{lv}", mc.get(p, j - 1, sha),
                                    make_manifest(p, j, data), frac=fr))
        print(split, repo, len(rows), flush=True)
    return pd.DataFrame(rows)


def load(split):
    return pd.read_pickle(OUT / f"v2_{split}.pkl")


def stage_build(D, mc):
    for s in SPLITS:
        f = OUT / f"v2_{s}.pkl"
        if not f.exists():
            t = time.time(); build_split(D, mc, s).to_pickle(f); print(s, "built in", round(time.time() - t), "s")


def metrics(df, pred, fams):
    df = df.assign(_p=np.asarray(pred, bool)); b = df[df.label == 0]; a = df[df.label == 1]
    tp, fp = int(a._p.sum()), int(b._p.sum()); prec = tp / max(tp + fp, 1); rec = a._p.mean() if len(a) else np.nan
    r = dict(FPR=b._p.mean(), FPR_highent=b[b.hiext]._p.mean(), recall=rec, precision=prec,
             F1=2 * prec * rec / max(prec + rec, 1e-9), n_benign=len(b), n_attack=len(a))
    for k in fams:
        r[f"recall_{k}"] = df[df.attack == k]._p.mean()
    return r


def boot(df, pred, B=1000):
    rng = np.random.default_rng(0); p = np.asarray(pred, bool); l = df.label.values; n = len(df); out = {"FPR": [], "recall": [], "F1": []}
    for _ in range(B):
        i = rng.integers(0, n, n); ll, pp = l[i], p[i]; tp, fp = (pp & (ll == 1)).sum(), (pp & (ll == 0)).sum()
        rec = tp / max((ll == 1).sum(), 1); prec = tp / max(tp + fp, 1)
        out["FPR"].append(fp / max((ll == 0).sum(), 1)); out["recall"].append(rec); out["F1"].append(2 * prec * rec / max(prec + rec, 1e-9))
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in out.items()}


def git(*a):
    return subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True).stdout.strip()


def stage_select(D=None, mc=None):
    tr, va = load("train"), load("val"); res = {"selection": [], "frozen": {}}
    for regime, fams in [("v1_families", V1F), ("all_families", ALLF)]:
        trr = tr[tr.attack.isin(["benign"] + fams)]; var = va[va.attack.isin(["benign"] + fams)]
        for det, fx in DETECTORS.items():
            best = None
            for m in CANDIDATES:
                mdl = fit(m, fx(trr), trr.label.values); s = score(mdl, m, fx(var))
                thr = threshold_rule(s[var.label.values == 0], m); r = metrics(var, s > thr, fams)
                rec = dict(regime=regime, detector=det, model=m, threshold=thr, val_F1=r["F1"], val_FPR=r["FPR"], val_recall=r["recall"])
                res["selection"].append(rec); print(rec)
                ok = r["FPR"] <= 0.01
                key = (ok, r["F1"], -r["FPR"])
                if best is None or key > best[0]:
                    best = (key, rec)
            res["frozen"][f"{regime}/{det}"] = best[1]
    res["selection_rule"] = "per detector and regime: max validation F1 subject to validation FPR <= 1% (else max F1); threshold = 99.5th pct of validation-benign scores, floored at 0.5"
    res["v1_frozen_model"] = json.loads((ROOT / "results" / "frozen_config.json").read_text())
    res["code_commit"] = git("rev-parse", "HEAD"); res["frozen_at"] = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    FROZEN.write_text(json.dumps(res, indent=2, default=float)); print(json.dumps(res["frozen"], indent=1, default=float))


def stage_test(D=None, mc=None):
    if not git("ls-files", str(FROZEN)) or git("status", "--porcelain", str(FROZEN)):
        sys.exit("frozen_v2.json must be committed and unchanged first.")
    if (OUT / "test_v2.json").exists():
        sys.exit("v2 test already run once.")
    cfg = json.loads(FROZEN.read_text()); tr, va, te = load("train"), load("val"), load("test")
    main = te[te.attack.isin(["benign"] + ALLF)]; dmg = te[te.attack.str.startswith("damage_")]
    out = {"n_test_benign": int((te.label == 0).sum()), "n_test_attack_per_family": int((te.attack == "full").sum())}
    models = {}
    # v1 frozen model (original v1 training data, unchanged)
    v1 = cfg["v1_frozen_model"]; v1tr = pd.read_pickle(ROOT / "results" / "protocol_train.pkl")
    m1 = fit(v1["model"], np.stack(v1tr.feat.values)[:, v1["columns"]], v1tr.label.values)
    models["ours_v1_frozen"] = (lambda df, m=m1: score(m, v1["model"], X_ours(df)[:, v1["columns"]]), v1["threshold"])
    for key, c in cfg["frozen"].items():
        regime, det = key.split("/"); fams = V1F if regime == "v1_families" else ALLF
        trr = tr[tr.attack.isin(["benign"] + fams)]; fx = DETECTORS[det]
        mdl = fit(c["model"], fx(trr), trr.label.values)
        models[key] = (lambda df, m=mdl, mm=c["model"], fx=fx: score(m, mm, fx(df)), c["threshold"])
    # entropy thresholds (no training)
    ent = lambda df: np.stack(df.wf.values)[:, 0]
    models["entropy_gt_7.5"] = (lambda df: (ent(df) > 7.5).astype(float), 0.5)
    models["entropy_increase_gt_1"] = (lambda df: ((np.stack(df.wf.values)[:, 0] - np.stack(df.wf.values)[:, 4]) > 1).astype(float), 0.5)
    det_res = {}
    for name, (f, thr) in models.items():
        p_main = f(main) > thr
        r_v1 = metrics(main[main.attack.isin(["benign"] + V1F)], p_main[main.attack.isin(["benign"] + V1F).values], V1F)
        r_all = metrics(main, p_main, ALLF)
        p_d = f(dmg) > thr
        curve = {lv: float(np.mean(p_d[(dmg.attack == f"damage_{lv}").values])) for lv in DAMAGE_LEVELS}
        frac = {lv: float(dmg[dmg.attack == f"damage_{lv}"].frac.mean()) for lv in DAMAGE_LEVELS}
        bins = [0, 0.02, 0.05, 0.10, 0.25, 0.50, 1.01]; cut = pd.cut(dmg.frac, bins, right=False)
        curve_bin = {str(k): dict(recall=float(np.mean(p_d[(cut == k).values])), n=int((cut == k).sum()))
                     for k in cut.cat.categories}
        det_res[name] = dict(threshold=thr, v1_families=r_v1, v1_families_ci=boot(main[main.attack.isin(["benign"] + V1F)], p_main[main.attack.isin(["benign"] + V1F).values]),
                             all_families=r_all, all_families_ci=boot(main, p_main), damage_recall=curve, damage_mean_fraction=frac, damage_recall_by_fraction=curve_bin)
        print(name, {k: round(v, 4) for k, v in r_all.items() if isinstance(v, float)}, curve, flush=True)
    out["detectors"] = det_res
    # leave-one-family-out for ours trained on all families (same frozen learner and threshold rule)
    c = cfg["frozen"]["all_families/ours"]; lofo = []
    for a in ALLF:
        k = tr.attack.isin(["benign"] + [x for x in ALLF if x != a]).values
        mdl = fit(c["model"], X_ours(tr[k]), tr[k].label.values)
        vb = va[va.label == 0]; t = threshold_rule(score(mdl, c["model"], X_ours(vb)), c["model"])
        sel = main.attack.isin(["benign", a]).values; p = score(mdl, c["model"], X_ours(main[sel])) > t
        r = metrics(main[sel], p, [a]); lofo.append(dict(held_out=a, recall=r[f"recall_{a}"], FPR=r["FPR"]))
        print("LOFO", lofo[-1], flush=True)
    out["ours_all_families_lofo"] = lofo
    out["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S %Z"); out["frozen_commit"] = git("log", "-1", "--format=%H", "--", str(FROZEN))
    (OUT / "test_v2.json").write_text(json.dumps(out, indent=2, default=float))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "build":
        D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb")); stage_build(D, MCache(D["blobs"]))
    else:
        {"select": stage_select, "test": stage_test}[st]()
