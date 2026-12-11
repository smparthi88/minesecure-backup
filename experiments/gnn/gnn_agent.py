"""GNN extension agent: builds backup graphs, trains graph models, writes results.

    python -I experiments/gnn/gnn_agent.py all        # build + train + evaluate + report
    python -I experiments/gnn/gnn_agent.py build      # only build/cached graphs
    python -I experiments/gnn/gnn_agent.py eval       # only train/evaluate/report

Idea
----
The paper's detector scores each file-version transition on its own. Real
ransomware encrypts many files in the same backup, so a backup is a graph:

  * nodes  = files that changed in one backup (benign edits and/or encrypted files),
             with the paper's 11 server-side transition features;
  * edges  = deduplication links the server already knows: two files are linked
             when their previous versions share at least one chunk fingerprint
             (chunks shared by more than MAX_DF files are ignored as boilerplate);
  * graph context = statistics of the whole backup (how many files changed,
             share of high-novelty / high-entropy changes), also server-visible.

Attack campaigns replace the paper's isolated attacked files: for a backup, a
family and a fraction f of the files present in both versions are encrypted
together, mixed with that backup's real benign edits.

Model: SIGN (Frasca et al., 2020), a scalable GNN that precomputes propagated
features [X, A X, A^2 X] (row-normalised A) plus graph pooling, then trains a
classifier on them. It is compared, under the SAME temporal split and the SAME
frozen threshold rule as the paper, with:
  rf_node    the paper's per-file random forest (features X only),
  rf_context X + graph pooling (no edges),
  sign_rf    SIGN features with a random forest,
  sign_hgb   SIGN features with gradient boosting.

Evaluation (all on the held-out temporal test split, thresholds from validation):
  1. node level: FPR (clean and attacked backups), recall per family and per f;
  2. backup level: attacked-backup detection, clean-backup false alarms;
  3. leave-one-family-out: train without one family, test on it.
"""
import json
import pickle
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import sparse

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from minesecure.mining.detector import transition_features  # noqa: E402
from run_all import make_manifest, MCache, HIGH_ENT_EXT  # noqa: E402
from attacks import ATTACKS  # noqa: E402
from protocol import split_range, fit, score, threshold_rule  # noqa: E402

OUT = ROOT / "results" / "gnn"; OUT.mkdir(parents=True, exist_ok=True)
SEED = {"train": 101, "val": 202, "test": 303}
FRACTIONS = [0.02, 0.05, 0.2, 1.0]       # share of eligible files encrypted in one backup
VARIANTS = {"train": 3, "val": 3, "test": 4}   # attacked copies per backup (plus one clean copy)
MAX_ATTACKED = 150                       # cap on encrypted files per backup (compute)
MAX_DF = 50                              # ignore chunks shared by more files than this
FAMILIES = list(ATTACKS)


# ------------------------------------------------------------------ graphs
def _edges(prev_manifests):
    """Undirected dedup edges between nodes whose previous versions share a chunk."""
    inv = defaultdict(set)
    for i, m in enumerate(prev_manifests):
        for t in set(m.tags):
            inv[t].add(i)
    pairs = set()
    for nodes in inv.values():
        if 1 < len(nodes) <= MAX_DF:
            s = sorted(nodes)
            for a in range(len(s)):
                for b in range(a + 1, len(s)):
                    pairs.add((s[a], s[b]))
    return sorted(pairs)


def build_split(D, mc, split):
    rnd = random.Random(SEED[split])
    graphs = []
    for repo, snaps in D["snapshots"].items():
        for j in split_range(len(snaps), split):
            prev, cur = snaps[j - 1][2], snaps[j][2]
            benign = [p for p, sha in cur.items() if p in prev and prev[p] != sha]
            eligible = [p for p in prev if p in cur]
            # one clean copy + attacked variants with (family, fraction)
            plans = [("clean", 0.0)]
            for _ in range(VARIANTS[split]):
                plans.append((rnd.choice(FAMILIES), rnd.choice(FRACTIONS)))
            for fam, f in plans:
                hit = set()
                if fam != "clean" and eligible:
                    k = min(MAX_ATTACKED, max(1, int(round(f * len(eligible)))))
                    hit = set(rnd.sample(eligible, min(k, len(eligible))))
                nodes = sorted(set(benign) | hit)
                if not nodes:
                    continue
                X, y, att, hi, prevm = [], [], [], [], []
                for p in nodes:
                    a = mc.get(p, j - 1, prev[p])
                    if p in hit:
                        b = make_manifest(p, j, ATTACKS[fam](D["blobs"][prev[p]]))
                        y.append(1); att.append(fam)
                    else:
                        b = mc.get(p, j, cur[p]); y.append(0); att.append("benign")
                    X.append(transition_features(a, b)); hi.append(p.lower().endswith(HIGH_ENT_EXT)); prevm.append(a)
                graphs.append(dict(repo=repo, j=j, split=split, family=fam, fraction=f,
                                   X=np.asarray(X, float), y=np.asarray(y, int), attack=np.asarray(att),
                                   hiext=np.asarray(hi), edges=_edges(prevm), n_eligible=len(eligible)))
        print(f"  {split}: {repo} done, {len(graphs)} graphs so far", flush=True)
    return graphs


def load_graphs(split):
    f = OUT / f"graphs_{split}.pkl"
    if f.exists():
        return pickle.load(open(f, "rb"))
    D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb")); mc = MCache(D["blobs"])
    t = time.time(); g = build_split(D, mc, split)
    pickle.dump(g, open(f, "wb")); print(f"built {split}: {len(g)} graphs in {time.time()-t:.0f}s", flush=True)
    return g


# ------------------------------------------------------------------ features
def _norm_adj(n, edges):
    if not edges:
        return sparse.csr_matrix((n, n))
    r, c = zip(*edges)
    A = sparse.coo_matrix((np.ones(2 * len(r)), (list(r) + list(c), list(c) + list(r))), shape=(n, n)).tocsr()
    deg = np.asarray(A.sum(1)).ravel(); deg[deg == 0] = 1
    return sparse.diags(1 / deg) @ A


def node_features(g, kind):
    X = g["X"]; n = len(X)
    if kind == "node":
        return X
    ctx = np.concatenate([X.mean(0), X.max(0),
                          [np.log1p(n), np.mean((X[:, 0] > 0.9) & (X[:, 2] > 7.0)), np.log1p(g["n_eligible"])]])
    C = np.repeat(ctx[None, :], n, 0)
    if kind == "context":
        return np.hstack([X, C])
    A = _norm_adj(n, g["edges"])
    AX = A @ X; A2X = A @ AX
    deg = np.asarray((A > 0).sum(1)).ravel()[:, None]
    return np.hstack([X, AX, A2X, np.log1p(deg), C])          # SIGN: [X, AX, A^2X] + pooling


def stack(graphs, kind):
    F, rows = [], []
    for gi, g in enumerate(graphs):
        F.append(node_features(g, kind))
        for i in range(len(g["y"])):
            rows.append((gi, g["family"], g["fraction"], g["y"][i], g["attack"][i], bool(g["hiext"][i])))
    meta = pd.DataFrame(rows, columns=["graph", "campaign", "fraction", "label", "attack", "hiext"])
    return np.vstack(F), meta


MODELS = {"rf_node": ("node", "random_forest"), "rf_context": ("context", "random_forest"),
          "sign_rf": ("sign", "random_forest"), "sign_hgb": ("sign", "hgb")}


# ------------------------------------------------------------------ evaluation
def node_metrics(meta, pred):
    m = meta.assign(p=pred); b, a = m[m.label == 0], m[m.label == 1]
    tp, fp = int(a.p.sum()), int(b.p.sum()); prec = tp / max(tp + fp, 1); rec = a.p.mean()
    clean = b[b.campaign == "clean"]; dirty = b[b.campaign != "clean"]
    r = dict(F1=2 * prec * rec / max(prec + rec, 1e-9), precision=prec, recall=rec, FPR=b.p.mean(),
             FPR_clean_backups=clean.p.mean(), FPR_attacked_backups=dirty.p.mean(), FPR_office=b[b.hiext].p.mean(),
             n_benign=len(b), n_attack=len(a))
    for k in FAMILIES:
        r[f"recall_{k}"] = a[a.attack == k].p.mean()
    for f in FRACTIONS:
        r[f"recall_f{f}"] = a[a.fraction == f].p.mean()
    return r


def backup_metrics(meta, pred):
    g = meta.assign(p=pred).groupby("graph").agg(alarm=("p", "max"), campaign=("campaign", "first"),
                                                 fraction=("fraction", "first"))
    clean, att = g[g.campaign == "clean"], g[g.campaign != "clean"]
    r = dict(backup_false_alarm=clean.alarm.mean(), backup_detection=att.alarm.mean(),
             n_clean=len(clean), n_attacked=len(att))
    for f in FRACTIONS:
        r[f"backup_detection_f{f}"] = att[att.fraction == f].alarm.mean()
    return r


def run_eval():
    tr, va, te = (load_graphs(s) for s in ("train", "val", "test"))
    res = {"setup": dict(graphs={s: len(g) for s, g in zip(("train", "val", "test"), (tr, va, te))},
                         fractions=FRACTIONS, max_df=MAX_DF, max_attacked=MAX_ATTACKED)}
    for name, (kind, model) in MODELS.items():
        t = time.time()
        Xtr, mtr = stack(tr, kind); Xva, mva = stack(va, kind); Xte, mte = stack(te, kind)
        m = fit(model, Xtr, mtr.label.values)
        thr = threshold_rule(score(m, model, Xva)[mva.label.values == 0], model)
        pte = score(m, model, Xte) > thr
        res[name] = dict(threshold=thr, node=node_metrics(mte, pte), backup=backup_metrics(mte, pte),
                         n_features=Xtr.shape[1], seconds=round(time.time() - t, 1))
        # leave-one-family-out: drop the family from train (and val threshold), test on test split
        lofo = {}
        for fam in FAMILIES:
            keep = (mtr.attack != fam).values
            mm = fit(model, Xtr[keep], mtr.label.values[keep])
            kv = (mva.label.values == 0)
            th = threshold_rule(score(mm, model, Xva)[kv], model)
            p = score(mm, model, Xte) > th
            sel = (mte.attack == fam).values
            lofo[fam] = float(p[sel].mean())
        res[name]["lofo_recall"] = lofo
        print(f"{name}: F1={res[name]['node']['F1']:.4f} FPR={res[name]['node']['FPR']:.4f} "
              f"LOFO={ {k: round(v,3) for k,v in lofo.items()} } ({res[name]['seconds']}s)", flush=True)
    json.dump(res, open(OUT / "gnn_results.json", "w"), indent=2, default=float)
    report(res)


def report(res):
    names = list(MODELS)
    L = ["# GNN extension: results (held-out temporal test split)", "",
         f"Graphs: {res['setup']['graphs']}; campaign fractions {res['setup']['fractions']}.", "",
         "## Node level", "", "| metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    keys = ["F1", "FPR", "FPR_clean_backups", "FPR_attacked_backups", "FPR_office", "recall"] + \
           [f"recall_{k}" for k in FAMILIES] + [f"recall_f{f}" for f in FRACTIONS]
    for k in keys:
        L.append(f"| {k} | " + " | ".join(f"{res[n]['node'][k]:.4f}" for n in names) + " |")
    L += ["", "## Backup level", "", "| metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for k in ["backup_false_alarm", "backup_detection"] + [f"backup_detection_f{f}" for f in FRACTIONS]:
        L.append(f"| {k} | " + " | ".join(f"{res[n]['backup'][k]:.4f}" for n in names) + " |")
    L += ["", "## Leave-one-family-out recall", "", "| family | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for fam in FAMILIES:
        L.append(f"| {fam} | " + " | ".join(f"{res[n]['lofo_recall'][fam]:.4f}" for n in names) + " |")
    (OUT / "GNN_RESULTS.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    stage = sys.argv[1] if len(sys.argv) > 1 else "all"
    if stage in ("build", "all"):
        for s in ("train", "val", "test"):
            load_graphs(s)
    if stage in ("eval", "all"):
        run_eval()
