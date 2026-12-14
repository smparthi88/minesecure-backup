"""Leakage-free evaluation of the backup-graph (GNN) detector.

Stages (run in this order; stage `select` writes results/gnn/frozen_gnn.json,
which must be committed to git before `test`, `loro` and `real` are run):

  python -I experiments/gnn/gnn_eval.py select   # validation only: choose model
  python -I experiments/gnn/gnn_eval.py test     # ONE run on the temporal test split, 5 seeds
  python -I experiments/gnn/gnn_eval.py loro     # leave-one-repository-out, all snapshots
  python -I experiments/gnn/gnn_eval.py real     # real ransomware (NapierOne) injected into test backups
  python -I experiments/gnn/gnn_eval.py report

Backups are graphs (see gnn_agent.py). Every backup appears once clean and
VARIANTS times with an attack campaign: a family and either a fraction f of the
eligible files or a single file ("slow" attack, one file per backup).
Five seeds change the campaigns and the model's random state.
Selection rule (fixed before looking at validation numbers): among candidates
whose mean validation node FPR <= 1% and mean validation backup detection >= 99%,
pick the lowest mean validation backup false-alarm rate; ties -> higher node F1.
Threshold rule: the paper's (99.5th percentile of validation benign scores, floor 0.5).
"""
import hashlib
import json
import pickle
import random
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "experiments" / "gnn")]
from minesecure.mining.detector import transition_features  # noqa: E402
from run_all import make_manifest, MCache, HIGH_ENT_EXT  # noqa: E402
from attacks import ATTACKS  # noqa: E402
from protocol import split_range  # noqa: E402
from gnn_agent import _edges, node_features, MAX_DF  # noqa: E402

OUT = ROOT / "results" / "gnn"; OUT.mkdir(parents=True, exist_ok=True)
CACHE = OUT / "cache"; CACHE.mkdir(exist_ok=True)
FROZEN = OUT / "frozen_gnn.json"
SEEDS = [1, 2, 3, 4, 5]
FAMILIES = list(ATTACKS)
FRACTIONS = [0.02, 0.05, 0.2, 1.0]
CAMPAIGNS = FRACTIONS + ["single"]
VARIANTS = 4
MAX_ATTACKED = 150
TARGET_FPR = 0.005
CANDIDATES = {"rf_node": ("node", "rf"), "rf_context": ("context", "rf"),
              "sign_rf": ("sign", "rf"), "sign_hgb": ("sign", "hgb")}


# ------------------------------------------------------------------ data
_D = None


def data():
    global _D
    if _D is None:
        D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb"))
        _D = (D, MCache(D["blobs"]))
    return _D


def build(split, seed, repos=None):
    """Graphs for every backup of the split: one clean copy + VARIANTS campaigns."""
    f = CACHE / f"{split}_s{seed}.pkl"
    if f.exists():
        return pickle.load(open(f, "rb"))
    D, mc = data(); rnd = random.Random(zlib.crc32(f'{split}-{seed}'.encode())); random.seed(seed * 7919)
    graphs = []
    for repo, snaps in D["snapshots"].items():
        for j in split_range(len(snaps), split):
            prev, cur = snaps[j - 1][2], snaps[j][2]
            benign = [p for p, sha in cur.items() if p in prev and prev[p] != sha]
            eligible = [p for p in prev if p in cur]
            plans = [("clean", 0.0)] + [(rnd.choice(FAMILIES), rnd.choice(CAMPAIGNS)) for _ in range(VARIANTS)]
            for fam, f_ in plans:
                hit = set()
                if fam != "clean" and eligible:
                    k = 1 if f_ == "single" else min(MAX_ATTACKED, max(1, int(round(f_ * len(eligible)))))
                    hit = set(rnd.sample(eligible, min(k, len(eligible))))
                nodes = sorted(set(benign) | hit)
                if not nodes:
                    continue
                X, y, att, hi, prevm = [], [], [], [], []
                for p in nodes:
                    a = mc.get(p, j - 1, prev[p])
                    if p in hit:
                        b = make_manifest(p, j, ATTACKS[fam](D["blobs"][prev[p]])); y.append(1); att.append(fam)
                    else:
                        b = mc.get(p, j, cur[p]); y.append(0); att.append("benign")
                    X.append(transition_features(a, b)); hi.append(p.lower().endswith(HIGH_ENT_EXT)); prevm.append(a)
                graphs.append(dict(repo=repo, j=j, split=split, family=fam, fraction=f_,
                                   X=np.asarray(X, float), y=np.asarray(y, int), attack=np.asarray(att),
                                   hiext=np.asarray(hi), edges=_edges(prevm), n_eligible=len(eligible)))
    pickle.dump(graphs, open(f, "wb"))
    print(f"  built {split} seed {seed}: {len(graphs)} graphs", flush=True)
    return graphs


def stack(graphs, kind):
    F, rows = [], []
    for gi, g in enumerate(graphs):
        F.append(node_features(g, kind))
        for i in range(len(g["y"])):
            rows.append((gi, g["repo"], g["j"], g["family"], str(g["fraction"]), g["y"][i], g["attack"][i], bool(g["hiext"][i])))
    meta = pd.DataFrame(rows, columns=["graph", "repo", "j", "campaign", "fraction", "label", "attack", "hiext"])
    return np.vstack(F), meta


def model(kind, seed):
    if kind == "rf":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=seed, n_jobs=-1)
    return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, class_weight="balanced", random_state=seed)


def thr_rule(scores):
    return max(float(np.quantile(scores, 1 - TARGET_FPR)), 0.5)


# ------------------------------------------------------------------ metrics
def node_metrics(meta, p):
    m = meta.assign(p=p); b, a = m[m.label == 0], m[m.label == 1]
    tp, fp = int(a.p.sum()), int(b.p.sum()); prec = tp / max(tp + fp, 1); rec = float(a.p.mean())
    r = dict(F1=2 * prec * rec / max(prec + rec, 1e-9), precision=prec, recall=rec, FPR=float(b.p.mean()),
             FPR_clean_backups=float(b[b.campaign == "clean"].p.mean()),
             FPR_attacked_backups=float(b[b.campaign != "clean"].p.mean()), FPR_office=float(b[b.hiext].p.mean()))
    for k in FAMILIES:
        r[f"recall_{k}"] = float(a[a.attack == k].p.mean())
    for c in CAMPAIGNS:
        r[f"recall_{c}"] = float(a[a.fraction == str(c)].p.mean())
    return r


def backup_table(meta, p):
    return meta.assign(p=p).groupby("graph").agg(alarm=("p", "max"), campaign=("campaign", "first"),
                                                 fraction=("fraction", "first"), repo=("repo", "first"), j=("j", "first"))


def backup_metrics(meta, p):
    g = backup_table(meta, p); clean, att = g[g.campaign == "clean"], g[g.campaign != "clean"]
    r = dict(backup_false_alarm=float(clean.alarm.mean()), backup_detection=float(att.alarm.mean()),
             n_clean=int(len(clean)), n_attacked=int(len(att)))
    for c in CAMPAIGNS:
        r[f"backup_detection_{c}"] = float(att[att.fraction == str(c)].alarm.mean())
    return r


def wilson(k, n, z=1.96):
    if n == 0:
        return [None, None]
    ph = k / n; d = 1 + z * z / n; c = ph + z * z / (2 * n); s = z * np.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n))
    return [max(0.0, (c - s) / d), min(1.0, (c + s) / d)]


def train_eval(name, tr, va, te, seed, lofo=False):
    kind, mk = CANDIDATES[name]
    Xtr, mtr = stack(tr, kind); Xva, mva = stack(va, kind); Xte, mte = stack(te, kind)
    m = model(mk, seed).fit(Xtr, mtr.label.values)
    thr = thr_rule(m.predict_proba(Xva)[mva.label.values == 0, 1])
    p = m.predict_proba(Xte)[:, 1] > thr
    out = dict(threshold=thr, node=node_metrics(mte, p), backup=backup_metrics(mte, p), _meta=mte, _p=p)
    if lofo:
        out["lofo"] = {}
        for fam in FAMILIES:
            keep = (mtr.attack != fam).values
            mm = model(mk, seed).fit(Xtr[keep], mtr.label.values[keep])
            th = thr_rule(mm.predict_proba(Xva)[mva.label.values == 0, 1])
            pp = mm.predict_proba(Xte)[:, 1] > th
            out["lofo"][fam] = float(pp[(mte.attack == fam).values].mean())
    return out


def agg(runs, path):
    v = np.array([r[path[0]][path[1]] for r in runs], float)
    return dict(mean=float(np.nanmean(v)), sd=float(np.nanstd(v)), per_seed=[float(x) for x in v])


# ------------------------------------------------------------------ stages
def stage_select():
    res = {}
    for name in CANDIDATES:
        runs = []
        for s in SEEDS:
            tr, va = build("train", s), build("val", s)
            # inner split of validation by snapshot for threshold vs. scoring (no test data used)
            js = sorted({(g["repo"], g["j"]) for g in va}); half = set(js[::2])
            va_thr = [g for g in va if (g["repo"], g["j"]) in half]; va_eval = [g for g in va if (g["repo"], g["j"]) not in half]
            r = train_eval(name, tr, va_thr, va_eval, s); r.pop("_meta"); r.pop("_p"); runs.append(r)
        res[name] = dict(val_node_FPR=agg(runs, ("node", "FPR")), val_node_F1=agg(runs, ("node", "F1")),
                         val_backup_false_alarm=agg(runs, ("backup", "backup_false_alarm")),
                         val_backup_detection=agg(runs, ("backup", "backup_detection")))
        print(name, {k: round(v["mean"], 4) for k, v in res[name].items()}, flush=True)
    ok = [n for n in res if res[n]["val_node_FPR"]["mean"] <= 0.01 and res[n]["val_backup_detection"]["mean"] >= 0.99]
    best = sorted(ok, key=lambda n: (res[n]["val_backup_false_alarm"]["mean"], -res[n]["val_node_F1"]["mean"]))[0]
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    code_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    frozen = dict(model=best, kind=CANDIDATES[best][0], learner=CANDIDATES[best][1], seeds=SEEDS,
                  selection_rule="val node FPR<=1% and backup detection>=99%; min val backup false alarm; tie->F1",
                  threshold_rule="quantile(val benign, 0.995) floored at 0.5", validation=res,
                  code_commit=commit, eval_code_sha256=code_hash, frozen_at=time.strftime("%Y-%m-%d %H:%M:%S"))
    FROZEN.write_text(json.dumps(frozen, indent=2))
    print("FROZEN:", best)


def _frozen():
    if not FROZEN.exists():
        sys.exit("run `select` and commit results/gnn/frozen_gnn.json first")
    st = subprocess.run(["git", "status", "--porcelain", str(FROZEN)], cwd=ROOT, capture_output=True, text=True).stdout
    if st.strip():
        sys.exit("frozen_gnn.json is not committed (or was changed) - commit it before testing")
    return json.loads(FROZEN.read_text())


def stage_test():
    fz = _frozen(); res = {}
    for name in list(CANDIDATES):  # all candidates reported; frozen one is the claim
        runs = []; tables = []
        for s in SEEDS:
            r = train_eval(name, build("train", s), build("val", s), build("test", s), s, lofo=True)
            tables.append(backup_table(r["_meta"], r["_p"]).assign(seed=s)); r.pop("_meta"); r.pop("_p"); runs.append(r)
        bt = pd.concat(tables); clean = bt[bt.campaign == "clean"]
        # clean backups are the same 44 snapshots in every seed: CI over the distinct backups
        per_backup = clean.groupby(["repo", "j"]).alarm.mean()
        k_any = int((per_backup > 0).sum())
        res[name] = dict(
            node={k: agg(runs, ("node", k)) for k in runs[0]["node"]},
            backup={k: agg(runs, ("backup", k)) for k in runs[0]["backup"]},
            lofo={f: dict(mean=float(np.mean([r["lofo"][f] for r in runs])), sd=float(np.std([r["lofo"][f] for r in runs])))
                  for f in FAMILIES},
            clean_backups=int(len(per_backup)), clean_backups_alarmed_any_seed=k_any,
            clean_backup_false_alarm_ci=wilson(int(round(per_backup.mean() * len(per_backup))), len(per_backup)))
        print(name, "F1", round(res[name]["node"]["F1"]["mean"], 4), "backupFA",
              round(res[name]["backup"]["backup_false_alarm"]["mean"], 4), flush=True)
    json.dump(dict(frozen=fz["model"], results=res), open(OUT / "test_results.json", "w"), indent=2, default=float)


def stage_loro():
    fz = _frozen(); res = {}
    allg = {s: build("train", s) + build("val", s) + build("test", s) for s in SEEDS[:3]}
    repos = sorted({g["repo"] for g in allg[1]})
    for name in list(CANDIDATES):  # all candidates reported; frozen one is the claim
        rows = []
        for s in SEEDS[:3]:
            for held in repos:
                tr = [g for g in allg[s] if g["repo"] != held and g["split"] == "train"]
                va = [g for g in allg[s] if g["repo"] != held and g["split"] == "val"]
                te = [g for g in allg[s] if g["repo"] == held]
                r = train_eval(name, tr, va, te, s)
                rows.append(dict(seed=s, repo=held, F1=r["node"]["F1"], FPR=r["node"]["FPR"],
                                 backup_false_alarm=r["backup"]["backup_false_alarm"], n_clean=r["backup"]["n_clean"],
                                 backup_detection=r["backup"]["backup_detection"]))
        df = pd.DataFrame(rows)
        n_clean = int(df.groupby("repo").n_clean.first().sum())
        fa = float((df.backup_false_alarm * df.n_clean).groupby(df.seed).sum().mean() / n_clean)
        res[name] = dict(per_repo=df.groupby("repo")[["F1", "FPR", "backup_false_alarm", "backup_detection"]].mean().to_dict("index"),
                         pooled_clean_backups=n_clean, pooled_backup_false_alarm=fa,
                         pooled_backup_false_alarm_ci=wilson(int(round(fa * n_clean)), n_clean),
                         mean_F1=float(df.F1.mean()), mean_backup_detection=float(df.backup_detection.mean()))
        print(name, {k: v for k, v in res[name].items() if k != "per_repo"}, flush=True)
    json.dump(res, open(OUT / "loro_results.json", "w"), indent=2, default=float)


def _real_transitions(orig_dir, zips):
    from real_ransomware import NAME, MAX, ciphertext_changed
    originals = {p.name.lower(): p for p in Path(orig_dir).iterdir() if p.is_file()}
    out = []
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
                if not changed:
                    continue
                a = make_manifest(key, 0, org); b = make_manifest(key, 1, enc)
                out.append(dict(strain=strain, prev=a, feat=transition_features(a, b), hi=True))
    return out


def stage_real(orig_dir, zips):
    """Inject REAL encrypted files (one strain at a time) into clean test backups."""
    fz = _frozen(); rng = random.Random(7)
    cache = CACHE / "real.pkl"
    if cache.exists():
        real = pickle.load(open(cache, "rb"))
    else:
        real = _real_transitions(orig_dir, zips); pickle.dump(real, open(cache, "wb"))
    by = {}
    for r in real:
        by.setdefault(r["strain"], []).append(r)
    te = build("test", 1); clean = [g for g in te if g["family"] == "clean"]
    graphs = list(clean)
    for strain, items in by.items():
        for g in clean:
            for k in (1, 5, 20):
                pick = rng.sample(items, min(k, len(items)))
                # node set: the backup's benign edits + the injected real encrypted files
                n0 = len(g["y"])
                X = np.vstack([g["X"], np.array([p["feat"] for p in pick], float)])
                # dedup edges: benign-benign as before, real-real through shared original chunks
                e_real = [(n0 + a, n0 + b) for a, b in _edges([p["prev"] for p in pick])]
                graphs.append(dict(repo=g["repo"], j=g["j"], split="test", family=strain, fraction=str(k),
                                   X=X, y=np.r_[g["y"], np.ones(len(pick), int)],
                                   attack=np.r_[g["attack"], np.array([strain] * len(pick))],
                                   hiext=np.r_[g["hiext"], np.ones(len(pick), bool)], edges=list(g["edges"]) + e_real,
                                   n_eligible=g["n_eligible"]))
    res = {}
    for name in list(CANDIDATES):  # all candidates reported; frozen one is the claim
        kind, mk = CANDIDATES[name]
        tr, va = build("train", 1), build("val", 1)
        Xtr, mtr = stack(tr, kind); Xva, mva = stack(va, kind)
        m = model(mk, 1).fit(Xtr, mtr.label.values)
        thr = thr_rule(m.predict_proba(Xva)[mva.label.values == 0, 1])
        F = np.vstack([node_features(g, kind) for g in graphs]); p = m.predict_proba(F)[:, 1] > thr
        meta_rows = []
        for gi, g in enumerate(graphs):
            for i in range(len(g["y"])):
                meta_rows.append((gi, g["family"], str(g["fraction"]), g["y"][i], g["attack"][i]))
        meta = pd.DataFrame(meta_rows, columns=["graph", "campaign", "k", "label", "attack"]).assign(p=p)
        a = meta[meta.label == 1]; b = meta[meta.label == 0]
        bt = meta.groupby("graph").agg(alarm=("p", "max"), campaign=("campaign", "first"), k=("k", "first"))
        res[name] = dict(real_file_recall=float(a.p.mean()), n_real_nodes=int(len(a)),
                         recall_by_strain=a.groupby("attack").p.mean().to_dict(),
                         recall_by_k=a.groupby("k").p.mean().to_dict(),
                         benign_FPR_in_injected_backups=float(b[b.campaign != "clean"].p.mean()),
                         backup_detection=float(bt[bt.campaign != "clean"].alarm.mean()),
                         backup_detection_by_k=bt[bt.campaign != "clean"].groupby("k").alarm.mean().to_dict(),
                         clean_backup_false_alarm=float(bt[bt.campaign == "clean"].alarm.mean()))
        print(name, {k: v for k, v in res[name].items() if not isinstance(v, dict)}, flush=True)
    json.dump(dict(n_real_files=len(real), strains={s: len(v) for s, v in by.items()}, results=res),
              open(OUT / "real_results.json", "w"), indent=2, default=float)


def stage_report():
    fz = json.loads(FROZEN.read_text()); best = fz["model"]
    L = ["# Backup-graph (GNN) detector: frozen evaluation", "",
         f"Frozen model (chosen on validation only): **{best}**; seeds {fz['seeds']}; frozen at commit {fz['code_commit'][:7]}.", "",
         "## Validation (model selection)", "", "| model | node FPR | node F1 | backup false alarm | backup detection |", "|---|---|---|---|---|"]
    for n, v in fz["validation"].items():
        L.append(f"| {n} | {v['val_node_FPR']['mean']:.4f} | {v['val_node_F1']['mean']:.4f} | "
                 f"{v['val_backup_false_alarm']['mean']:.4f} | {v['val_backup_detection']['mean']:.4f} |")
    if (OUT / "test_results.json").exists():
        t = json.load(open(OUT / "test_results.json"))["results"]; names = list(t)
        L += ["", "## Test split (mean ± sd over 5 seeds)", "", "| metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for sec, keys in [("node", ["F1", "FPR", "FPR_clean_backups", "FPR_attacked_backups", "FPR_office", "recall"] +
                           [f"recall_{c}" for c in CAMPAIGNS]),
                          ("backup", ["backup_false_alarm", "backup_detection"] + [f"backup_detection_{c}" for c in CAMPAIGNS])]:
            for k in keys:
                L.append(f"| {sec}: {k} | " + " | ".join(f"{t[n][sec][k]['mean']:.4f} ± {t[n][sec][k]['sd']:.4f}" for n in names) + " |")
        for f in FAMILIES:
            L.append(f"| LOFO recall {f} | " + " | ".join(f"{t[n]['lofo'][f]['mean']:.4f} ± {t[n]['lofo'][f]['sd']:.4f}" for n in names) + " |")
        L.append("| clean backups (distinct) | " + " | ".join(str(t[n]["clean_backups"]) for n in names) + " |")
        L.append("| clean backup false alarm 95% CI | " + " | ".join(
            f"[{t[n]['clean_backup_false_alarm_ci'][0]:.3f}, {t[n]['clean_backup_false_alarm_ci'][1]:.3f}]" for n in names) + " |")
    if (OUT / "loro_results.json").exists():
        r = json.load(open(OUT / "loro_results.json")); names = list(r)
        L += ["", "## Leave-one-repository-out (all snapshots of the held-out repo; 3 seeds)", "",
              "| metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for k in ["mean_F1", "mean_backup_detection", "pooled_backup_false_alarm", "pooled_clean_backups"]:
            L.append(f"| {k} | " + " | ".join(f"{r[n][k]:.4f}" if isinstance(r[n][k], float) else str(r[n][k]) for n in names) + " |")
        L.append("| backup false alarm 95% CI | " + " | ".join(
            f"[{r[n]['pooled_backup_false_alarm_ci'][0]:.3f}, {r[n]['pooled_backup_false_alarm_ci'][1]:.3f}]" for n in names) + " |")
    if (OUT / "real_results.json").exists():
        r = json.load(open(OUT / "real_results.json")); res = r["results"]; names = list(res)
        L += ["", f"## Real ransomware injected into clean test backups ({r['n_real_files']} files, {r['strains']})", "",
              "| metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for k in ["real_file_recall", "benign_FPR_in_injected_backups", "backup_detection", "clean_backup_false_alarm"]:
            L.append(f"| {k} | " + " | ".join(f"{res[n][k]:.4f}" for n in names) + " |")
        for k in ["1", "5", "20"]:
            L.append(f"| backup detection, {k} real files | " + " | ".join(f"{res[n]['backup_detection_by_k'][k]:.4f}" for n in names) + " |")
        for s in sorted(r["strains"]):
            L.append(f"| recall {s} | " + " | ".join(f"{res[n]['recall_by_strain'][s]:.4f}" for n in names) + " |")
    (OUT / "GNN_FROZEN_RESULTS.md").write_text("\n".join(L) + "\n"); print("\n".join(L))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "select":
        stage_select()
    elif st == "test":
        stage_test()
    elif st == "loro":
        stage_loro()
    elif st == "real":
        stage_real(sys.argv[2], sys.argv[3:])
    elif st == "report":
        stage_report()
