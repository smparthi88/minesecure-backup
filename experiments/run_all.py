"""Run every experiment on the real snapshot dataset and write CSV/JSON results.
Usage: python -I experiments/run_all.py data/snapshots.pkl results/
"""
import hashlib
import json
import pickle
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from minesecure.core.chunking import cdc_chunks, fixed_chunks, fp
from minesecure.core.store import Manifest, BackupStore
from minesecure.crypto.mle import KeyServer, MLEClient
from minesecure.crypto import pow as powm
from minesecure.mining.sketch import chunk_sketch
from minesecure.mining.detector import (ChangeMiner, SupervisedMiner, transition_features, baseline_entropy,
                                        baseline_entropy_delta, _profile, FEATURES)
from minesecure.mining.restore import select_restore_points
from minesecure.mining import trigger as trg
from attacks import ATTACKS

SEED = 7
random.seed(SEED); np.random.seed(SEED)
HIGH_ENT_EXT = (".docx", ".pptx", ".odt", ".xlsx", ".epub", ".png", ".jpg", ".jpeg", ".pdf", ".gz", ".zip",
                ".woff", ".woff2", ".ico", ".gif")


def make_manifest(path, v, data):
    chunks = cdc_chunks(data)
    return Manifest(path, v, len(data), [fp(c) for c in chunks], [len(c) for c in chunks],
                    [chunk_sketch(c) for c in chunks], data[:4])


class MCache:
    def __init__(self, blobs):
        self.blobs, self.c = blobs, {}

    def get(self, path, v, sha):
        if sha not in self.c:
            self.c[sha] = make_manifest(path, v, self.blobs[sha])
        m = self.c[sha]
        return Manifest(path, v, m.size, m.tags, m.lengths, m.sketches, m.header)


# ------------------------------------------------------------------ storage
def storage_study(D, out):
    rows = []
    for repo, snaps in D["snapshots"].items():
        raw = 0; seen_file = set(); u_file = 0
        seen_fsc = set(); u_fsc = 0; seen_cdc = set(); u_cdc = 0; n_cdc = 0
        cdc_cache, fsc_cache = {}, {}
        for _, _, files in snaps:
            for path, sha in files.items():
                b = D["blobs"][sha]; raw += len(b)
                if sha not in seen_file:
                    seen_file.add(sha); u_file += len(b)
                if sha not in fsc_cache:
                    fsc_cache[sha] = [(fp(c), len(c)) for c in fixed_chunks(b)]
                    cdc_cache[sha] = [(fp(c), len(c)) for c in cdc_chunks(b)]
                for f, l in fsc_cache[sha]:
                    if f not in seen_fsc:
                        seen_fsc.add(f); u_fsc += l
                for f, l in cdc_cache[sha]:
                    if f not in seen_cdc:
                        seen_cdc.add(f); u_cdc += l; n_cdc += 1
        enc_cdc = u_cdc + 16 * n_cdc  # + AES-GCM tag per stored chunk
        rows.append(dict(repo=repo, snapshots=len(snaps), raw_MB=raw / 1e6, file_dedup_MB=u_file / 1e6,
                         fsc_dedup_MB=u_fsc / 1e6, cdc_dedup_MB=u_cdc / 1e6, enc_cdc_MB=enc_cdc / 1e6,
                         ratio_file=raw / u_file, ratio_fsc=raw / u_fsc, ratio_cdc=raw / u_cdc,
                         ratio_enc_cdc=raw / enc_cdc))
    df = pd.DataFrame(rows)
    tot = df[["raw_MB", "file_dedup_MB", "fsc_dedup_MB", "cdc_dedup_MB", "enc_cdc_MB"]].sum()
    df.loc[len(df)] = dict(repo="ALL", snapshots=df.snapshots.sum(), **tot.to_dict(),
                           ratio_file=tot.raw_MB / tot.file_dedup_MB, ratio_fsc=tot.raw_MB / tot.fsc_dedup_MB,
                           ratio_cdc=tot.raw_MB / tot.cdc_dedup_MB, ratio_enc_cdc=tot.raw_MB / tot.enc_cdc_MB)
    df.to_csv(out / "storage.csv", index=False)
    print(df.round(2).to_string()); return df


# ------------------------------------------------------------------ crypto / end-to-end check
def crypto_study(D, out):
    ks = KeyServer(); cli = MLEClient(ks)
    store = BackupStore(cli)
    snaps = D["snapshots"]["pydocx"][-5:]
    t0 = time.time(); nbytes = 0
    for v, (_, _, files) in enumerate(snaps):
        for p, sha in files.items():
            store.put(p, v, D["blobs"][sha]); nbytes += len(D["blobs"][sha])
    t_put = time.time() - t0
    # verify every stored file round-trips byte-exactly
    ok = all(store.get(p, v) == D["blobs"][sha] for v, (_, _, f) in enumerate(snaps) for p, sha in f.items())
    # cross-client dedup: second client with same key server derives same tags
    cli2 = MLEClient(ks); s2 = BackupStore(cli2)
    p0, sha0 = next(iter(snaps[-1][2].items()))
    same = s2.put(p0, 0, D["blobs"][sha0]).tags == store.manifests[(p0, len(snaps) - 1)].tags
    # PoW: honest client passes, client knowing only the root fails
    chunks = cdc_chunks(D["blobs"][sha0]); mt = powm.MerkleTree(chunks)
    ch = powm.challenge(len(chunks))
    honest = all(powm.verify(mt.root, chunks[i], mt.proof(i)) for i in ch)
    cheat = any(powm.verify(mt.root, b"guess", mt.proof(i)) for i in ch)
    # micro-benchmarks
    sample = b"".join(D["blobs"][s] for s in list(snaps[-1][2].values())[:200])[:20_000_000]
    t = time.time(); cs = cdc_chunks(sample); t_chunk = time.time() - t
    t = time.time(); [chunk_sketch(c) for c in cs]; t_sk = time.time() - t
    c3 = MLEClient(ks); t = time.time(); ks_ = [c3.key_for(fp(c)) for c in cs]; t_key = time.time() - t
    t = time.time(); [MLEClient.encrypt(k, c) for k, c in zip(ks_, cs)]; t_enc = time.time() - t
    res = dict(files_put=sum(len(s[2]) for s in snaps), MB_put=nbytes / 1e6, put_MBps=nbytes / 1e6 / t_put,
               roundtrip_ok=ok, cross_client_dedup=same, pow_honest_pass=honest, pow_cheat_pass=cheat,
               keyserver_queries=ks.queries, stored_MB=store.bytes_stored / 1e6,
               bench_MB=len(sample) / 1e6, chunks=len(cs),
               cdc_MBps=len(sample) / 1e6 / t_chunk, sketch_MBps=len(sample) / 1e6 / t_sk,
               keygen_per_s=len(cs) / t_key, aesgcm_MBps=len(sample) / 1e6 / t_enc)
    json.dump(res, open(out / "crypto.json", "w"), indent=2); print(res); return res


# ------------------------------------------------------------------ detection + restore
def build_transitions(D, mc):
    """benign transitions of changed files, with snapshot index and split."""
    rows = []
    for repo, snaps in D["snapshots"].items():
        n = len(snaps); cut = int(0.7 * n)
        for j in range(1, n):
            prev, cur = snaps[j - 1][2], snaps[j][2]
            for p, sha in cur.items():
                if p in prev and prev[p] != sha:
                    a = mc.get(p, j - 1, prev[p]); b = mc.get(p, j, sha)
                    rows.append(dict(repo=repo, j=j, path=p, split="train" if j < cut else "test", label=0,
                                     attack="benign", hiext=p.lower().endswith(HIGH_ENT_EXT),
                                     feat=transition_features(a, b),
                                     b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b)))
    return rows


def build_attacks(D, mc, split, per=300):
    rows = []
    for repo, snaps in D["snapshots"].items():
        n = len(snaps); cut = int(0.7 * n)
        rng = range(cut, n) if split == "test" else range(1, cut)
        cands = [(j, p) for j in rng for p in snaps[j - 1][2] if p in snaps[j][2]]
        for name, fn in ATTACKS.items():
            for j, p in random.sample(cands, min(per, len(cands))):
                sha = snaps[j - 1][2][p]; a = mc.get(p, j - 1, sha)
                b = make_manifest(p, j, fn(D["blobs"][sha]))
                rows.append(dict(repo=repo, j=j, path=p, split=split, label=1, attack=name,
                                 hiext=p.lower().endswith(HIGH_ENT_EXT), feat=transition_features(a, b),
                                 b_ent=baseline_entropy(b), b_dent=baseline_entropy_delta(a, b)))
    return rows


def _metrics(te, pred, name):
    te = te.assign(_p=pred); b = te[te.label == 0]
    r = dict(method=name, benign_FPR_all=b._p.mean(), benign_FPR_highent_types=b[b.hiext]._p.mean(),
             benign_FPR_text_types=b[~b.hiext]._p.mean())
    for a in ATTACKS:
        r[f"recall_{a}"] = te[te.attack == a]._p.mean()
    r["recall_all"] = te[te.label == 1]._p.mean()
    tp = int((te.label.eq(1) & te._p).sum()); fpn = int((te.label.eq(0) & te._p).sum())
    r["precision"] = tp / max(tp + fpn, 1)
    r["F1"] = 2 * r["precision"] * r["recall_all"] / max(r["precision"] + r["recall_all"], 1e-9)
    return r


def detection_study(D, mc, out):
    df = pd.DataFrame(build_transitions(D, mc) + build_attacks(D, mc, "train") + build_attacks(D, mc, "test"))
    df.to_pickle(out / "transitions.pkl")
    tr, te = df[df.split == "train"], df[df.split == "test"].copy()
    Xtr, ytr, Xte = np.stack(tr.feat.values), tr.label.values, np.stack(te.feat.values)
    # P1: temporal split, all attack families
    sup = SupervisedMiner().fit(Xtr, ytr)
    iso = ChangeMiner().fit(Xtr[ytr == 0])
    te["score"] = sup.score(Xte)
    rows = [_metrics(te, sup.predict(Xte), "ours_supervised"), _metrics(te, iso.predict(Xte), "ours_unsupervised_iforest"),
            _metrics(te, te.b_ent.values, "baseline_entropy_gt_7.5"), _metrics(te, te.b_dent.values, "baseline_entropy_delta_gt_1")]
    res = pd.DataFrame(rows); res.to_csv(out / "detection.csv", index=False); print(res.round(3).T.to_string())
    meta = dict(train_benign=int((ytr == 0).sum()), train_attack=int(ytr.sum()), test_benign=int((te.label == 0).sum()),
                test_attack=int(te.label.sum()), test_benign_highent=int(((te.label == 0) & te.hiext).sum()),
                auc_supervised=roc_auc_score(te.label, te.score), auc_iforest=roc_auc_score(te.label, iso.score(Xte)),
                threshold=sup.thr)
    json.dump(meta, open(out / "detection_meta.json", "w"), indent=2); print(meta)
    # P2: leave-one-attack-family-out (unseen ransomware behaviour)
    lofo = []
    for a in ATTACKS:
        keep = (tr.attack != a).values
        m = SupervisedMiner().fit(Xtr[keep], ytr[keep])
        sel = (te.attack.isin(["benign", a])).values
        r = _metrics(te[sel], m.predict(Xte[sel]), f"unseen_{a}")
        lofo.append(dict(held_out=a, recall=r[f"recall_{a}"], FPR=r["benign_FPR_all"],
                         baseline_dent_recall=te[te.attack == a].b_dent.mean()))
    pd.DataFrame(lofo).to_csv(out / "leave_one_attack_out.csv", index=False); print(pd.DataFrame(lofo).round(3).to_string())
    # P3: leave-one-repository-out (unseen data domain)
    loro = []
    for rp in D["snapshots"]:
        k = (tr.repo != rp).values; m = SupervisedMiner().fit(Xtr[k], ytr[k])
        s = (te.repo == rp).values
        r = _metrics(te[s], m.predict(Xte[s]), rp)
        loro.append(dict(held_out_repo=rp, recall=r["recall_all"], FPR=r["benign_FPR_all"], precision=r["precision"], F1=r["F1"],
                         baseline_dent_recall=te[s & (te.label == 1).values].b_dent.mean(),
                         baseline_dent_FPR=te[s & (te.label == 0).values].b_dent.mean()))
    pd.DataFrame(loro).to_csv(out / "leave_one_repo_out.csv", index=False); print(pd.DataFrame(loro).round(3).to_string())
    # ablation on P1
    ab = []
    for name, cols in {"full": list(range(11)), "no_history_relative": [0, 1, 2, 4, 6, 7, 9, 10],
                       "no_dedup_metadata": [2, 3, 4, 5, 6, 7, 8, 10], "dedup_metadata_only": [0, 1, 9],
                       "no_windowed_entropy": [0, 1, 2, 3, 6, 7, 8, 9, 10]}.items():
        m = SupervisedMiner().fit(Xtr[:, cols], ytr); r = _metrics(te, m.predict(Xte[:, cols]), name)
        ab.append({k: r[k] for k in ["method", "benign_FPR_all", "benign_FPR_highent_types", "recall_all", "precision", "F1"]
                   + [f"recall_{a}" for a in ATTACKS]})
    pd.DataFrame(ab).to_csv(out / "ablation.csv", index=False); print(pd.DataFrame(ab).round(3).to_string())
    pd.DataFrame({"label": te.label, "attack": te.attack, "score": te.score, "hiext": te.hiext}).to_csv(out / "scores.csv", index=False)
    return sup


def restore_study(D, mc, miner, out, frac=0.5, attack="full"):
    rows = []
    for repo, snaps in D["snapshots"].items():
        n = len(snaps); cut = int(0.7 * n); ja = (cut + n) // 2
        files = list(snaps[ja - 1][2])
        victims = set(random.sample([p for p in files if p in snaps[ja][2]], int(frac * len(files))))
        # build version chains from cut-1 .. n-1 ; victims get encrypted content from ja on (frozen thereafter)
        content, chains, enc_cache = {}, defaultdict(list), {}
        flagged_ours, flagged_ent = set(), set()
        snap_novel = []
        for j in range(cut - 1, n):
            new_bytes = tot = 0
            for p, sha in snaps[j][2].items():
                if p in victims and j >= ja:
                    if p not in enc_cache:
                        enc_cache[p] = ATTACKS[attack](D["blobs"][snaps[ja - 1][2][p]])
                    key = ("enc", p)
                else:
                    key = sha
                prevkey = content.get(p)
                if prevkey != key:
                    chains[p].append(j)
                    data = enc_cache[p] if key == ("enc", p) else D["blobs"][sha]
                    b = make_manifest(p, j, data) if key == ("enc", p) else mc.get(p, j, sha)
                    if prevkey is not None:
                        pdata_sha = prevkey
                        a = mc.get(p, j, pdata_sha) if not isinstance(pdata_sha, tuple) else make_manifest(p, j, enc_cache[p])
                        f = transition_features(a, b)
                        if miner.predict([f])[0]: flagged_ours.add((p, j))
                        if baseline_entropy(b): flagged_ent.add((p, j))
                        new_bytes += f[0] * b.size
                content[p] = key
                tot += D["blobs"][sha].__len__()
            snap_novel.append(new_bytes / max(tot, 1))
        truth = {p: (ja - 1 if p in victims else n - 1) for p in chains}
        def ver_at(p, j):  # chain version effective at snapshot j
            vs = [v for v in chains[p] if v <= j]; return vs[-1] if vs else None
        def score(choice):
            ok = bad_enc = lost = 0
            for p, c in choice.items():
                t = ver_at(p, truth[p]); ok += (c == t)
                if p in victims and c is not None and c >= ja: bad_enc += 1
                if p not in victims and c != t: lost += 1
            return ok / len(choice), bad_enc / max(len(victims), 1), lost / max(len(choice) - len(victims), 1)
        latest = {p: chains[p][-1] for p in chains}
        ours = select_restore_points(chains, flagged_ours)
        ent = select_restore_points(chains, flagged_ent)
        # snapshot-level dedup-ratio detector: roll every file back to before the first anomalous snapshot
        hist = np.array(snap_novel[:max(2, ja - cut)])
        thr = hist.mean() + 3 * hist.std()
        bad = [cut - 1 + i for i, v in enumerate(snap_novel) if v > thr]
        rb = (bad[0] - 1) if bad else n - 1
        snap = {p: ver_at(p, rb) for p in chains}
        for name, ch in [("latest_snapshot", latest), ("snapshot_rollback_dedup_ratio", snap),
                         ("per_file_entropy", ent), ("ours_per_file_mined", ours)]:
            acc, enc_left, lost = score(ch)
            rows.append(dict(repo=repo, method=name, files=len(chains), victims=len(victims), attack_snapshot=ja,
                             correct=acc, encrypted_restored=enc_left, legit_updates_lost=lost))
    df = pd.DataFrame(rows); df.to_csv(out / "restore.csv", index=False)
    print(df.groupby("method")[["correct", "encrypted_restored", "legit_updates_lost"]].mean().round(3).to_string())
    return df


# ------------------------------------------------------------------ trigger
def trigger_study(D, out):
    rows = []
    for repo, act in D["commits"].items():
        act = sorted(act); t = np.array([a[0] for a in act], float); m = np.array([a[1] for a in act], float)
        t_end = t[-1]; split = t_end - 2 * 365 * 86400
        trn, tst = t < split, t >= split
        if tst.sum() < 20 or trn.sum() < 20: continue
        g, theta = trg.learn_trigger(t[trn], m[trn])
        tt, mm = t[tst], m[tst]
        mined = trg.mined_schedule(tt, mm, g, theta)
        e_mined = trg.exposure(tt, mm, mined, t_end + g)
        daily = trg.periodic_schedule(split, t_end, 86400)
        e_daily = trg.exposure(tt, mm, daily, t_end + 86400)
        eq = trg.periodic_schedule(split, t_end, (t_end - split) / max(len(mined), 1))
        e_eq = trg.exposure(tt, mm, eq, t_end + (t_end - split) / max(len(mined), 1))
        rows.append(dict(repo=repo, commits_test=int(tst.sum()), gap_h=g / 3600, theta_KB=theta / 1e3,
                         backups_mined=len(mined), backups_daily=len(daily),
                         exposure_mined=e_mined, exposure_daily=e_daily, exposure_periodic_same_count=e_eq,
                         reduction_vs_same_count=1 - e_mined / e_eq, backups_saved_vs_daily=1 - len(mined) / len(daily),
                         exposure_ratio_vs_daily=e_mined / e_daily))
    df = pd.DataFrame(rows); df.to_csv(out / "trigger.csv", index=False); print(df.round(3).to_string()); return df


if __name__ == "__main__":
    D = pickle.load(open(sys.argv[1], "rb")); out = Path(sys.argv[2]); out.mkdir(exist_ok=True)
    only = sys.argv[3].split(",") if len(sys.argv) > 3 else ["storage", "crypto", "detect", "trigger"]
    mc = MCache(D["blobs"])
    if "storage" in only: storage_study(D, out)
    if "crypto" in only: crypto_study(D, out)
    if "trigger" in only: trigger_study(D, out)
    if "detect" in only:
        miner = detection_study(D, mc, out)
        restore_study(D, mc, miner, out)
