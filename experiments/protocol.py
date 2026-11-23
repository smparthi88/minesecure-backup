"""Leakage-free evaluation protocol.

Stage A (python -I experiments/protocol.py select):
  temporal split per repository: train = first 60% of snapshots,
  validation = next 20%, test = last 20%. Attack examples are generated
  separately for each split with different seeds. Every design choice
  (model family, feature set, threshold rule) is made on VALIDATION only.
  The chosen configuration is written to results/frozen_config.json.
  -> commit that file to git BEFORE stage B.

Stage B (python -I experiments/protocol.py test):
  loads the frozen config, refuses to run if it is missing or changed after
  it was committed, evaluates ONCE on the test split (detection with
  bootstrap 95% CIs, unseen-family and unseen-repo generalisation) and runs
  the repeated restore study on the test window.
"""
import hashlib
import json
import pickle
import random
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from minesecure.mining.detector import transition_features, baseline_entropy, baseline_entropy_delta
from minesecure.mining.restore import select_restore_points
from run_all import make_manifest, MCache, HIGH_ENT_EXT
from attacks import ATTACKS

RES = ROOT / "results"; FROZEN = RES / "frozen_config.json"
SPLITS = {"train": (0.0, 0.6), "val": (0.6, 0.8), "test": (0.8, 1.0)}
ATTACK_N = {"train": 300, "val": 150, "test": 300}
SPLIT_SEED = {"train": 11, "val": 22, "test": 33}
FEATURE_SETS = {
    "full": list(range(11)),
    "no_history_relative": [0, 1, 2, 4, 6, 7, 9, 10],
    "no_dedup_metadata": [2, 3, 4, 5, 6, 7, 8, 10],
    "dedup_metadata_only": [0, 1, 9],
    "no_windowed_entropy": [0, 1, 2, 3, 6, 7, 8, 9, 10],
}
TARGET_FPR = 0.005


def split_range(n, split):
    lo, hi = SPLITS[split]
    return range(max(1, int(lo * n)), int(hi * n) if split != "test" else n)


# ------------------------------------------------------------------ data
def build(D, mc, split):
    random.seed(SPLIT_SEED[split])
    rows = []
    for repo, snaps in D["snapshots"].items():
        js = split_range(len(snaps), split)
        for j in js:
            prev, cur = snaps[j - 1][2], snaps[j][2]
            for p, sha in cur.items():
                if p in prev and prev[p] != sha:
                    a, b = mc.get(p, j - 1, prev[p]), mc.get(p, j, sha)
                    rows.append(dict(repo=repo, j=j, path=p, split=split, label=0, attack="benign",
                                     hiext=p.lower().endswith(HIGH_ENT_EXT), feat=transition_features(a, b),
                                     b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b)))
        cands = [(j, p) for j in js for p in snaps[j - 1][2] if p in snaps[j][2]]
        for name, fn in ATTACKS.items():
            for j, p in random.sample(cands, min(ATTACK_N[split], len(cands))):
                sha = snaps[j - 1][2][p]; a = mc.get(p, j - 1, sha)
                b = make_manifest(p, j, fn(D["blobs"][sha]))
                rows.append(dict(repo=repo, j=j, path=p, split=split, label=1, attack=name,
                                 hiext=p.lower().endswith(HIGH_ENT_EXT), feat=transition_features(a, b),
                                 b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b)))
    return pd.DataFrame(rows)


def load_or_build(D, mc, split):
    f = RES / f"protocol_{split}.pkl"
    if f.exists():
        return pd.read_pickle(f)
    df = build(D, mc, split); df.to_pickle(f); return df


# ------------------------------------------------------------------ models
MODELS = {
    "iforest": lambda: IsolationForest(n_estimators=300, random_state=0),
    "logreg": lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
    "random_forest": lambda: RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0, n_jobs=-1),
    "hgb": lambda: HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, class_weight="balanced", random_state=0),
}


def fit(model_name, X, y):
    m = MODELS[model_name]()
    if model_name == "iforest":
        m.fit(X[y == 0])
    else:
        m.fit(X, y)
    return m


def score(m, model_name, X):
    return -m.score_samples(X) if model_name == "iforest" else m.predict_proba(X)[:, 1]


def threshold_rule(val_benign_scores, model_name):
    """Frozen rule: (1 - TARGET_FPR) quantile of validation-benign scores,
    floored at 0.5 for probabilistic models."""
    q = float(np.quantile(val_benign_scores, 1 - TARGET_FPR))
    return q if model_name == "iforest" else max(q, 0.5)


def metrics(df, pred):
    df = df.assign(_p=np.asarray(pred, bool)); b = df[df.label == 0]; a = df[df.label == 1]
    tp, fp = int(a._p.sum()), int(b._p.sum())
    prec = tp / max(tp + fp, 1); rec = a._p.mean() if len(a) else np.nan
    r = dict(FPR=b._p.mean(), FPR_highent=b[b.hiext]._p.mean(), recall=rec, precision=prec,
             F1=2 * prec * rec / max(prec + rec, 1e-9))
    for k in ATTACKS:
        r[f"recall_{k}"] = df[df.attack == k]._p.mean()
    return r


def bootstrap_ci(df, pred, B=1000, seed=0):
    rng = np.random.default_rng(seed); pred = np.asarray(pred, bool); n = len(df)
    keys = ["FPR", "FPR_highent", "recall", "precision", "F1"]; vals = {k: [] for k in keys}
    lab, hi = df.label.values, df.hiext.values
    for _ in range(B):
        i = rng.integers(0, n, n); l, p, h = lab[i], pred[i], hi[i]
        tp, fp = (p & (l == 1)).sum(), (p & (l == 0)).sum()
        rec = tp / max((l == 1).sum(), 1); prec = tp / max(tp + fp, 1)
        vals["FPR"].append(fp / max((l == 0).sum(), 1)); vals["FPR_highent"].append((p & (l == 0) & h).sum() / max(((l == 0) & h).sum(), 1))
        vals["recall"].append(rec); vals["precision"].append(prec); vals["F1"].append(2 * prec * rec / max(prec + rec, 1e-9))
    return {k: (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))) for k, v in vals.items()}


def git_commit():
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    except Exception:
        return "unknown"


# ------------------------------------------------------------------ stage A
def stage_select(D, mc):
    tr, va = load_or_build(D, mc, "train"), load_or_build(D, mc, "val")
    Xtr, ytr = np.stack(tr.feat.values), tr.label.values
    Xva = np.stack(va.feat.values)
    rows = []
    for mname in MODELS:
        for fname, cols in FEATURE_SETS.items():
            m = fit(mname, Xtr[:, cols], ytr)
            s = score(m, mname, Xva[:, cols])
            thr = threshold_rule(s[va.label.values == 0], mname)
            r = metrics(va, s > thr); r.update(model=mname, features=fname, threshold=thr)
            rows.append(r); print(f"{mname:14s} {fname:22s} F1={r['F1']:.4f} FPR={r['FPR']:.4f} recall={r['recall']:.4f}")
    sel = pd.DataFrame(rows); sel.to_csv(RES / "validation_model_selection.csv", index=False)
    ok = sel[sel.FPR <= 0.01]
    best = (ok if len(ok) else sel).sort_values(["F1", "FPR"], ascending=[False, True]).iloc[0]
    cfg = dict(model=best.model, features=best.features, columns=FEATURE_SETS[best.features],
               threshold_rule=f"quantile(val_benign, {1 - TARGET_FPR}) floored at 0.5 (non-iforest)",
               threshold=float(best.threshold), selection_criterion="max validation F1 s.t. validation FPR <= 1%",
               val_F1=float(best.F1), val_FPR=float(best.FPR), split=SPLITS,
               train_rows=int(len(tr)), val_rows=int(len(va)), code_commit=git_commit(),
               frozen_at=time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    FROZEN.write_text(json.dumps(cfg, indent=2)); print("\nFROZEN:", json.dumps(cfg, indent=2))


# ------------------------------------------------------------------ stage B
def check_frozen():
    if not FROZEN.exists():
        sys.exit("No frozen config. Run stage A and commit it first.")
    r = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", str(FROZEN)], capture_output=True, text=True).stdout
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", str(FROZEN)], capture_output=True, text=True).stdout
    if not tracked.strip() or r.strip():
        sys.exit("frozen_config.json must be committed and unchanged before the test run.")
    return json.loads(FROZEN.read_text())


def stage_test(D, mc):
    cfg = check_frozen(); cols, mname = cfg["columns"], cfg["model"]
    if (RES / "test_run.json").exists():
        sys.exit("Test split was already evaluated once (results/test_run.json). Not re-running.")
    tr, va, te = load_or_build(D, mc, "train"), load_or_build(D, mc, "val"), load_or_build(D, mc, "test")
    Xtr, ytr = np.stack(tr.feat.values)[:, cols], tr.label.values
    Xva, Xte = np.stack(va.feat.values)[:, cols], np.stack(te.feat.values)[:, cols]
    m = fit(mname, Xtr, ytr); thr = cfg["threshold"]
    s_te = score(m, mname, Xte); pred = s_te > thr
    out = {"frozen_config": cfg, "test_rows": int(len(te)), "test_benign": int((te.label == 0).sum()),
           "test_attack": int(te.label.sum()), "test_benign_highent": int(((te.label == 0) & te.hiext).sum())}
    det = {"ours": (metrics(te, pred), bootstrap_ci(te, pred)),
           "baseline_entropy_gt_7.5": (metrics(te, te.b_ent.values), bootstrap_ci(te, te.b_ent.values)),
           "baseline_entropy_delta_gt_1": (metrics(te, te.b_dent.values), bootstrap_ci(te, te.b_dent.values))}
    out["detection"] = {k: dict(point=v[0], ci95=v[1]) for k, v in det.items()}
    # unseen family: drop family from training (same frozen hyper-parameters and threshold rule)
    lofo = []
    for a in ATTACKS:
        k = (tr.attack != a).values; mm = fit(mname, Xtr[k], ytr[k])
        t = threshold_rule(score(mm, mname, Xva[(va.label == 0).values]), mname)
        sel = te.attack.isin(["benign", a]).values; p = score(mm, mname, Xte[sel]) > t
        r = metrics(te[sel], p)
        lofo.append(dict(held_out=a, recall=r[f"recall_{a}"], FPR=r["FPR"], baseline_dent_recall=te[te.attack == a].b_dent.mean()))
    out["unseen_family"] = lofo
    # unseen repository
    loro = []
    for rp in D["snapshots"]:
        k = (tr.repo != rp).values; mm = fit(mname, Xtr[k], ytr[k])
        vk = ((va.repo != rp) & (va.label == 0)).values
        t = threshold_rule(score(mm, mname, Xva[vk]), mname)
        s = (te.repo == rp).values; r = metrics(te[s], score(mm, mname, Xte[s]) > t)
        loro.append(dict(held_out_repo=rp, F1=r["F1"], recall=r["recall"], FPR=r["FPR"], precision=r["precision"]))
    out["unseen_repo"] = loro
    out["restore"] = restore_repeated(D, mc, m, mname, cols, thr)
    out["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    (RES / "test_run.json").write_text(json.dumps(out, indent=2, default=float))
    print(json.dumps({k: out[k] for k in ["test_benign", "test_attack"]}, indent=1))
    for k, v in out["detection"].items():
        print(k, {kk: round(vv, 4) for kk, vv in v["point"].items() if kk in ["FPR", "FPR_highent", "recall", "precision", "F1"]})
    print(pd.DataFrame(lofo).round(3).to_string()); print(pd.DataFrame(loro).round(4).to_string())


# ------------------------------------------------------------------ restore (repeated)
def run_scenario(D, mc, repo, ja, victims, attack, predict, rng_seed):
    random.seed(rng_seed)
    snaps = D["snapshots"][repo]; n = len(snaps); start = split_range(n, "test").start
    content, chains, enc = {}, defaultdict(list), {}
    flag_ours, flag_ent, novel = set(), set(), []
    pend = []  # (path, j, feat, ent_flag)
    for j in range(start - 1, n):
        new_b = tot = 0
        for p, sha in snaps[j][2].items():
            atk = p in victims and j >= ja and p in snaps[ja - 1][2]
            if atk and p not in enc:
                enc[p] = ATTACKS[attack](D["blobs"][snaps[ja - 1][2][p]])
            key = ("enc", p) if atk else sha
            prev = content.get(p)
            if prev != key:
                chains[p].append(j)
                b = make_manifest(p, j, enc[p]) if atk else mc.get(p, j, sha)
                if prev is not None:
                    a = mc.get(p, j, prev) if not isinstance(prev, tuple) else make_manifest(p, j, enc[p])
                    f = transition_features(a, b); pend.append((p, j, f, baseline_entropy(b)))
                    new_b += f[0] * b.size
            content[p] = key; tot += len(D["blobs"][sha])
        novel.append(new_b / max(tot, 1))
    if pend:
        P = predict(np.array([x[2] for x in pend]))
        for (p, j, _, e), flag in zip(pend, P):
            if flag: flag_ours.add((p, j))
            if e: flag_ent.add((p, j))
    vic = {p for p in victims if p in chains}
    truth = {p: (ja - 1 if p in vic else n - 1) for p in chains}
    def at(p, j):
        vs = [v for v in chains[p] if v <= j]; return vs[-1] if vs else None
    def sc(choice):
        ok = enc_left = lost = 0
        for p, c in choice.items():
            t = at(p, truth[p]); ok += (c == t)
            if p in vic and c is not None and c >= ja: enc_left += 1
            if p not in vic and c != t: lost += 1
        return ok / len(choice), enc_left / max(len(vic), 1), lost / max(len(choice) - len(vic), 1)
    hist = np.array(novel[:max(2, ja - start)]); thr = hist.mean() + 3 * hist.std()
    bad = [start - 1 + i for i, v in enumerate(novel) if v > thr]; rb = (bad[0] - 1) if bad else n - 1
    res = {}
    for name, ch in [("latest_snapshot", {p: chains[p][-1] for p in chains}),
                     ("snapshot_rollback", {p: at(p, rb) for p in chains}),
                     ("per_file_entropy", select_restore_points(chains, flag_ent)),
                     ("ours", select_restore_points(chains, flag_ours))]:
        res[name] = sc(ch)
    return res


def restore_repeated(D, mc, m, mname, cols, thr, seeds=(0, 1, 2), fracs=(0.1, 0.5, 0.9)):
    predict = lambda X: score(m, mname, X[:, cols]) > thr
    rows = []
    for repo, snaps in D["snapshots"].items():
        n = len(snaps); js = list(split_range(n, "test"))[1:-1] or list(split_range(n, "test"))
        for seed in seeds:
            for frac in fracs:
                for attack in ATTACKS:
                    rr = random.Random(int(hashlib.md5(f"{repo}|{seed}|{frac}|{attack}".encode()).hexdigest()[:8], 16))
                    ja = rr.choice(js); files = [p for p in snaps[ja - 1][2] if p in snaps[ja][2]]
                    victims = set(rr.sample(files, max(1, int(frac * len(files)))))
                    res = run_scenario(D, mc, repo, ja, victims, attack, predict, rr.randrange(1 << 30))
                    for meth, (acc, encl, lost) in res.items():
                        rows.append(dict(repo=repo, seed=seed, frac=frac, attack=attack, attack_snapshot=ja,
                                         method=meth, correct=acc, encrypted_restored=encl, legit_lost=lost))
        print("restore done:", repo, flush=True)
    df = pd.DataFrame(rows); df.to_csv(RES / "restore_repeated.csv", index=False)
    summ = {}
    for meth, g in df.groupby("method"):
        summ[meth] = {}
        for k in ["correct", "encrypted_restored", "legit_lost"]:
            v = g[k].values; boot = np.random.default_rng(0).choice(v, (1000, len(v))).mean(1)
            summ[meth][k] = dict(mean=float(v.mean()), ci95=(float(np.percentile(boot, 2.5)), float(np.percentile(boot, 97.5))))
    summ["n_scenarios"] = int(len(df) / df.method.nunique())
    print(json.dumps(summ, indent=1)); return summ


if __name__ == "__main__":
    D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb")); mc = MCache(D["blobs"])
    {"select": stage_select, "test": stage_test}[sys.argv[1]](D, mc)
