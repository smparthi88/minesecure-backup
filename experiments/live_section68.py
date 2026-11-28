"""Section 6.8: results on the live laptop deployment (run once collection ends).

Usage:
    python experiments/live_section68.py <MineSecure_Data folder> [end-date YYYY-MM-DD]

Reads only the agent's output (changes.jsonl, attacks.jsonl): keyed chunk hashes,
chunk lengths and coarse sketches. No file names or contents are needed.
Uses the FROZEN model and threshold from results/frozen_config.json, trained on
the same training split as every other experiment; nothing is re-tuned on live data.

Writes results/live_section68.json and results/live_section68.md.
"""
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "experiments"))
from minesecure.live_ingest import load as load_transitions, HIGH_ENT_EXT  # noqa: E402
from minesecure.mining.trigger import learn_trigger, mined_schedule, periodic_schedule, exposure  # noqa: E402

DAY = 86400
RNG = np.random.default_rng(0)


def _ci(x, stat, n=1000):
    x = np.asarray(x)
    if len(x) == 0:
        return [None, None]
    b = [stat(x[RNG.integers(0, len(x), len(x))]) for _ in range(n)]
    return [float(np.quantile(b, 0.025)), float(np.quantile(b, 0.975))]


def read_events(folder, t_end=None, dev=None):
    """Events of one device key. A new config.json (new key) starts a new device id whose
    keyed hashes cannot be linked to the old ones, so only the latest device is analysed."""
    ev = []
    for line in open(Path(folder) / "changes.jsonl", encoding="utf-8"):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue  # a line cut by a power-off
        if t_end is None or e["t"] < t_end:
            ev.append(e)
    dev = dev or ev[-1]["dev"]
    ev = [e for e in ev if e["dev"] == dev]
    seen, out = set(), []
    for e in ev:  # drop deletions of files tracked under an older key (not this device's files)
        if e["kind"] == "delete" and e["fid"] not in seen:
            continue
        seen.add(e["fid"]); out.append(e)
    return out, dev


def collection_stats(ev):
    t = [e["t"] for e in ev]
    t0 = min(t); first_scan_end = max(e["t"] for e in ev if e["kind"] == "new" and e["t"] - t0 < DAY)
    mods = [e for e in ev if e["kind"] == "modify"]
    late_new = [e for e in ev if e["kind"] == "new" and e["t"] > first_scan_end]
    days = max(1, int(np.ceil((max(t) - t0) / DAY)))
    per_day = Counter(int((e["t"] - t0) // DAY) for e in mods)
    return dict(start=time.strftime("%Y-%m-%d", time.localtime(t0)),
                end=time.strftime("%Y-%m-%d", time.localtime(max(t))), days=days,
                files_first_scan=sum(e["kind"] == "new" and e["t"] <= first_scan_end for e in ev),
                files_created_later=len(late_new), modifications=len(mods),
                deletions=sum(e["kind"] == "delete" for e in ev),
                modifications_per_day_median=float(np.median([per_day.get(d, 0) for d in range(days)])),
                modifications_per_day_max=max(per_day.values()) if per_day else 0,
                active_days=len(per_day),
                ext_of_modifications=dict(Counter(e["ext"] or "(none)" for e in mods).most_common(10)))


def storage(ev):
    total = 0; uniq_chunks = {}; uniq_files = {}
    for e in ev:
        if e["kind"] == "delete":
            continue
        total += e["size"]
        for f, n in zip(e["fps"], e["lens"]):
            uniq_chunks.setdefault(f, n)
        uniq_files.setdefault(tuple(e["fps"]), e["size"])
    cdc, fh = sum(uniq_chunks.values()), sum(uniq_files.values())
    return dict(logical_MB=total / 1e6, file_hash_MB=fh / 1e6, cdc_MB=cdc / 1e6,
                file_hash_ratio=total / max(fh, 1), cdc_ratio=total / max(cdc, 1))


def detection(folder, ev_t_end, dev):
    import pandas as pd
    from protocol import fit, score, load_or_build
    cfg = json.loads((ROOT / "results" / "frozen_config.json").read_text())
    tr = load_or_build(None, None, "train"); cols = cfg["columns"]
    model = fit(cfg["model"], np.stack(tr.feat.values)[:, cols], tr.label.values)
    rows = [r for r in load_transitions(folder) if r["dev"] == dev and (ev_t_end is None or r["t"] < ev_t_end)]
    df = pd.DataFrame(rows)
    if df.empty:
        return dict(note="no transitions")
    df["flag"] = score(model, cfg["model"], np.stack(df.feat.values)[:, cols]) > cfg["threshold"]
    ben, atk = df[df.label == 0], df[df.label == 1]
    tp, fp = int(atk.flag.sum()), int(ben.flag.sum()); fn = len(atk) - tp
    f1 = 2 * tp / max(2 * tp + fp + fn, 1)
    office = ben[ben.hiext]
    res = dict(threshold=cfg["threshold"], frozen_commit=cfg.get("code_commit"),
               benign_transitions=len(ben), attack_transitions=len(atk),
               FPR=fp / max(len(ben), 1), FPR_CI=_ci(ben.flag.values, np.mean),
               FPR_office=float(office.flag.mean()) if len(office) else None, office_transitions=len(office),
               recall=tp / max(len(atk), 1), recall_CI=_ci(atk.flag.values, np.mean), F1=f1,
               recall_by_attack={k: float(g.flag.mean()) for k, g in atk.groupby("attack")},
               n_by_attack={k: int(len(g)) for k, g in atk.groupby("attack")},
               false_alarm_ext=dict(Counter(ben[ben.flag].ext).most_common(5)))
    return res


def trigger(ev):
    last, times, masses = {}, [], []
    for e in sorted(ev, key=lambda e: e["t"]):
        k = e["fid"]
        if e["kind"] == "delete":
            last.pop(k, None); continue
        if e["kind"] == "modify" and k in last:
            old = set(last[k])
            m = sum(n for f, n in zip(e["fps"], e["lens"]) if f not in old)
            if m > 0:
                times.append(e["t"]); masses.append(m)
        last[k] = e["fps"]
    if len(times) < 20:
        return dict(note="too few modifications for the trigger study", modifications=len(times))
    times, masses = np.array(times, float), np.array(masses, float)
    cut = times[0] + (times[-1] - times[0]) / 2           # learn on first half, test on second half
    tr, te = times < cut, times >= cut
    g, theta = learn_trigger(times[tr], masses[tr])
    tt, mm = times[te], masses[te]
    t_end = tt[-1] + DAY
    ours = mined_schedule(list(tt), list(mm), g, theta)
    daily = periodic_schedule(cut, t_end, DAY)
    same_n = periodic_schedule(cut, t_end, (t_end - cut) / max(len(ours), 1))
    e_ours, e_daily, e_same = (exposure(tt, mm, b, t_end) for b in (ours, daily, same_n))
    return dict(gap_s=g, theta_bytes=theta, test_modifications=int(te.sum()),
                backups_ours=len(ours), backups_daily=len(daily),
                exposure_ours_vs_daily=e_ours / max(e_daily, 1e-9),
                exposure_ours_vs_periodic_same_count=e_ours / max(e_same, 1e-9))


def to_md(r):
    c, s, d, t = r["collection"], r["storage"], r["detection"], r["trigger"]
    L = [f"## Section 6.8 live results ({c['start']} to {c['end']}, {c['days']} days)", "",
         f"- Files at first scan: {c['files_first_scan']:,}; created later: {c['files_created_later']:,}; "
         f"modifications: {c['modifications']:,} on {c['active_days']} active days "
         f"(median {c['modifications_per_day_median']:.0f}/day, max {c['modifications_per_day_max']}); deletions: {c['deletions']:,}",
         f"- Storage: {s['logical_MB']:.1f} MB logical -> file-hash {s['file_hash_MB']:.1f} MB "
         f"({s['file_hash_ratio']:.2f}x), CDC {s['cdc_MB']:.1f} MB ({s['cdc_ratio']:.2f}x)"]
    if "FPR" in d:
        L += [f"- Detection (frozen model, threshold {d['threshold']}): FPR {100*d['FPR']:.2f}% "
              f"[{100*d['FPR_CI'][0]:.2f}, {100*d['FPR_CI'][1]:.2f}] on {d['benign_transitions']:,} real edits; "
              f"office/high-entropy FPR {100*(d['FPR_office'] or 0):.2f}% (n={d['office_transitions']}); "
              f"recall {100*d['recall']:.1f}% [{100*d['recall_CI'][0]:.1f}, {100*d['recall_CI'][1]:.1f}] "
              f"on {d['attack_transitions']} in-memory attacks; F1 {d['F1']:.4f}",
              "- Recall by attack: " + ", ".join(f"{k} {100*v:.1f}% (n={d['n_by_attack'][k]})"
                                                  for k, v in d["recall_by_attack"].items())]
    if "backups_ours" in t:
        L += [f"- Trigger (learned on first half, tested on second): {t['backups_ours']} backups vs "
              f"{t['backups_daily']} daily; exposure {t['exposure_ours_vs_daily']:.3f}x daily, "
              f"{t['exposure_ours_vs_periodic_same_count']:.3f}x periodic with the same count"]
    else:
        L += [f"- Trigger: {t.get('note')}"]
    return "\n".join(L) + "\n"


def main(folder, end_date=None):
    t_end = time.mktime(time.strptime(end_date, "%Y-%m-%d")) + DAY if end_date else None
    ev, dev = read_events(folder, t_end)
    r = dict(device=dev, collection=collection_stats(ev), storage=storage(ev),
             detection=detection(folder, t_end, dev), trigger=trigger(ev))
    out = ROOT / "results"
    json.dump(r, open(out / "live_section68.json", "w"), indent=2, default=float)
    md = to_md(r); (out / "live_section68.md").write_text(md, encoding="utf-8"); print(md)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
