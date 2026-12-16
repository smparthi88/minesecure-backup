"""Repeated restore study (same 225 scenarios as v1, experiments/protocol.py)
re-run with the frozen v3 change miner. Writes results/v3/restore_v3.json."""
import json, pickle, sys
from pathlib import Path
import numpy as np
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments"), str(ROOT / "experiments" / "v2")]
import protocol
from protocol import fit
from run_all import MCache
from v3_eval import load as load3
from v2_eval import X_ours
protocol.RES = ROOT / "results" / "v3"          # keep the v1 restore files untouched
cfg = json.loads((ROOT / "results" / "v3" / "frozen_v3.json").read_text())["frozen"]["ours"]
tr = load3("train"); m = fit(cfg["model"], X_ours(tr), tr.label.values)
D = pickle.load(open(ROOT / "data" / "snapshots.pkl", "rb")); mc = MCache(D["blobs"])
summ = protocol.restore_repeated(D, mc, m, cfg["model"], list(range(11)), cfg["threshold"])
(ROOT / "results" / "v3" / "restore_v3.json").write_text(json.dumps(summ, indent=2, default=float))
