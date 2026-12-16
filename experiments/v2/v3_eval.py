"""v3: remove the header/size shortcut found in v2.

v2 showed that every change-miner variant missed encryption that leaves the
file header and size intact (damage attacks: 0% recall even when most of the
file was encrypted), because every simulated training attack changed the
first bytes and appended a footer. v3 randomises these nuisance properties in
TRAINING: each attack is, with probability 1/2, applied in a "stealth" form
that keeps the first h bytes (h in {512, 4096}) and adds no footer.

Evaluation uses a FRESHLY generated test set (new seeds), so the damage
attacks seen in v2 are not reused:
  - all 10 families in standard and stealth form
  - damage curve (header and size kept, 512-B blocks at random)
Stages: build -> select (validation only, writes frozen_v3.json; commit) -> test (once).
"""
import json
import pickle
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "experiments" / "v2")]
import attacks as A1
import attacks_v2 as A2
from run_all import make_manifest, MCache
from protocol import split_range, fit, score, threshold_rule, SPLITS
from attacks_v2 import ALL, DAMAGE_LEVELS, damage
from v2_eval import row, metrics, boot, git, DETECTORS, CANDIDATES, X_ours

OUT = ROOT / "results" / "v3"; OUT.mkdir(parents=True, exist_ok=True)
FROZEN = OUT / "frozen_v3.json"
N = {"train": 300, "val": 150, "test": 300}
SEED = {"train": 2011, "val": 2022, "test": 2033}
FAMS = list(ALL); STEALTH = [f + "+stealth" for f in FAMS]


def stealth_apply(fn, d):
    h = random.choice([512, 4096])
    if len(d) <= h + 64:
        return None
    saved = A1._footer, A2._footer; A1._footer = A2._footer = lambda: b""
    try:
        return d[:h] + fn(d[h:])
    finally:
        A1._footer, A2._footer = saved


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
                sha = snaps[j - 1][2][p]; d = D["blobs"][sha]; a = mc.get(p, j - 1, sha)
                if split == "test":          # both forms, separately labelled
                    rows.append(row(repo, j, p, split, 1, name, a, make_manifest(p, j, fn(d))))
                    s = stealth_apply(fn, d)
                    if s is not None:
                        rows.append(row(repo, j, p, split, 1, name + "+stealth", a, make_manifest(p, j, s)))
                else:                        # training/validation: random form
                    s = stealth_apply(fn, d) if random.random() < 0.5 else None
                    rows.append(row(repo, j, p, split, 1, name + ("+stealth" if s is not None else ""), a,
                                    make_manifest(p, j, s if s is not None else fn(d))))
        if split == "test":
            for lv in DAMAGE_LEVELS:
                for j, p in random.sample(cands, min(N[split], len(cands))):
                    sha = snaps[j - 1][2][p]; data, fr = damage(D["blobs"][sha], lv)
                    if data is not None:
                        rows.append(row(repo, j, p, split, 1, f"damage_{lv}", mc.get(p, j - 1, sha), make_manifest(p, j, data), frac=fr))
        print(split, repo, len(rows), flush=True)
    return pd.DataFrame(rows)


def load(s):
    return pd.read_pickle(OUT / f"v3_{s}.pkl")


def stage_select():
    tr, va = load("train"), load("val"); res = {"selection": [], "frozen": {}}
    for det in ["ours", "entropy_ml"]:
        fx = DETECTORS[det]; best = None
        for m in CANDIDATES:
            mdl = fit(m, fx(tr), tr.label.values); s = score(mdl, m, fx(va))
            thr = threshold_rule(s[va.label.values == 0], m); r = metrics(va, s > thr, [])
            rec = dict(detector=det, model=m, threshold=thr, val_F1=r["F1"], val_FPR=r["FPR"], val_recall=r["recall"])
            res["selection"].append(rec); print(rec, flush=True)
            key = (r["FPR"] <= 0.01, r["F1"], -r["FPR"])
            if best is None or key > best[0]:
                best = (key, rec)
        res["frozen"][det] = best[1]
    res["selection_rule"] = "max validation F1 s.t. validation FPR <= 1%; threshold = 99.5th pct of validation-benign scores, floored at 0.5"
    res["code_commit"] = git("rev-parse", "HEAD"); res["frozen_at"] = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    FROZEN.write_text(json.dumps(res, indent=2, default=float)); print(json.dumps(res["frozen"], indent=1, default=float))


def stage_test():
    if not git("ls-files", str(FROZEN)) or git("status", "--porcelain", str(FROZEN)):
        sys.exit("frozen_v3.json must be committed and unchanged first.")
    if (OUT / "test_v3.json").exists():
        sys.exit("v3 test already run once.")
    cfg = json.loads(FROZEN.read_text()); tr, va, te = load("train"), load("val"), load("test")
    main = te[~te.attack.str.startswith("damage_")]; dmg = te[te.attack.str.startswith("damage_")]
    models = {}
    for det, c in cfg["frozen"].items():
        fx = DETECTORS[det]; mdl = fit(c["model"], fx(tr), tr.label.values)
        models[f"v3/{det}"] = (lambda df, m=mdl, mm=c["model"], fx=fx: score(m, mm, fx(df)), c["threshold"])
    # earlier frozen models, unchanged, for comparison
    v1 = json.loads((ROOT / "results" / "frozen_config.json").read_text()); v1tr = pd.read_pickle(ROOT / "results" / "protocol_train.pkl")
    m1 = fit(v1["model"], np.stack(v1tr.feat.values)[:, v1["columns"]], v1tr.label.values)
    models["v1/ours_frozen"] = (lambda df: score(m1, v1["model"], X_ours(df)[:, v1["columns"]]), v1["threshold"])
    v2 = json.loads((ROOT / "results" / "v2" / "frozen_v2.json").read_text()); v2tr = pd.read_pickle(ROOT / "results" / "v2" / "v2_train.pkl")
    for key in ["all_families/ours", "all_families/entropy_ml"]:
        c = v2["frozen"][key]; det = key.split("/")[1]; fx = DETECTORS[det]
        mdl = fit(c["model"], fx(v2tr), v2tr.label.values)
        models[f"v2/{det}"] = (lambda df, m=mdl, mm=c["model"], fx=fx: score(m, mm, fx(df)), c["threshold"])
    ent = lambda df: np.stack(df.wf.values)
    models["entropy_increase_gt_1"] = (lambda df: ((ent(df)[:, 0] - ent(df)[:, 4]) > 1).astype(float), 0.5)
    out = {"n_test_benign": int((te.label == 0).sum()), "detectors": {}}
    bins = [0, 0.02, 0.05, 0.10, 0.25, 0.50, 1.01]; cut = pd.cut(dmg.frac, bins, right=False)
    for name, (f, thr) in models.items():
        p = f(main) > thr; pd_ = f(dmg) > thr
        std = main.attack.isin(["benign"] + FAMS).values; st = main.attack.isin(["benign"] + STEALTH).values
        r = dict(threshold=thr,
                 standard=metrics(main[std], p[std], FAMS), standard_ci=boot(main[std], p[std]),
                 stealth=metrics(main[st], p[st], STEALTH), stealth_ci=boot(main[st], p[st]),
                 overall=metrics(main, p, []),
                 damage_by_fraction={str(k): dict(recall=float(np.mean(pd_[(cut == k).values])), n=int((cut == k).sum())) for k in cut.cat.categories})
        out["detectors"][name] = r
        print(name, "FPR", round(r["standard"]["FPR"] * 100, 2), "hiFPR", round(r["standard"]["FPR_highent"] * 100, 1),
              "std rec", round(r["standard"]["recall"] * 100, 2), "stealth rec", round(r["stealth"]["recall"] * 100, 2),
              {k: round(v["recall"], 3) for k, v in r["damage_by_fraction"].items()}, flush=True)
    # unseen family (v3/ours learner): hold out a family in both forms
    c = cfg["frozen"]["ours"]; lofo = []
    for a in FAMS:
        k = ~tr.attack.isin([a, a + "+stealth"]).values; mdl = fit(c["model"], X_ours(tr[k]), tr[k].label.values)
        t = threshold_rule(score(mdl, c["model"], X_ours(va[va.label == 0])), c["model"])
        sel = main.attack.isin(["benign", a, a + "+stealth"]).values; pp = score(mdl, c["model"], X_ours(main[sel])) > t
        sub = main[sel].assign(_p=pp)
        lofo.append(dict(held_out=a, recall_standard=float(sub[sub.attack == a]._p.mean()),
                         recall_stealth=float(sub[sub.attack == a + "+stealth"]._p.mean()), FPR=float(sub[sub.label == 0]._p.mean())))
        print("LOFO", lofo[-1], flush=True)
    out["v3_ours_lofo"] = lofo
    out["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S %Z"); out["frozen_commit"] = git("log", "-1", "--format=%H", "--", str(FROZEN))
    (OUT / "test_v3.json").write_text(json.dumps(out, indent=2, default=float))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "build":
        D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb")); mc = MCache(D["blobs"])
        for s in SPLITS:
            f = OUT / f"v3_{s}.pkl"
            if not f.exists():
                build_split(D, mc, s).to_pickle(f)
    else:
        {"select": stage_select, "test": stage_test}[st]()
