"""Convert agent output (changes.jsonl, attacks.jsonl) into detector transitions."""
import json
from pathlib import Path
from .core.store import Manifest
from .mining.detector import transition_features

HIGH_ENT_EXT = (".docx", ".pptx", ".odt", ".xlsx", ".epub", ".png", ".jpg", ".jpeg", ".pdf", ".gz", ".zip")


def _m(fid, v, d):
    return Manifest(fid, v, d["size"], d["fps"], d["lens"], [tuple(s) for s in d["sk"]], d["hdr"])


def load(folder):
    folder = Path(folder); rows = []
    last = {}
    for line in open(folder / "changes.jsonl", encoding="utf-8"):
        e = json.loads(line); key = (e["dev"], e["fid"])
        if e["kind"] == "delete":
            last.pop(key, None); continue
        cur = _m(e["fid"], e["t"], e)
        if e["kind"] == "modify" and key in last:
            rows.append(dict(dev=e["dev"], t=e["t"], ext=e["ext"], label=0, attack="benign",
                             hiext=e["ext"] in HIGH_ENT_EXT, feat=transition_features(last[key], cur)))
        last[key] = cur
    ap = folder / "attacks.jsonl"
    if ap.exists():
        for line in open(ap, encoding="utf-8"):
            a = json.loads(line)
            rows.append(dict(dev=a["dev"], t=a["t"], ext=a["ext"], label=1, attack=a["attack"],
                             hiext=a["ext"] in HIGH_ENT_EXT,
                             feat=transition_features(_m(a["fid"], 0, a["base"]), _m(a["fid"], 1, a["attacked"]))))
    return rows
