"""Ransomware-aware change mining over encrypted-dedup metadata.

Each file version transition (v-1 -> v) is described using ONLY what the
server holds: ciphertext-tag overlap (dedup novelty), chunk lengths, and the
client-attached quantised sketches. Features are relative to the file's own
history, so files that are *normally* high-entropy (png, zip, gz) are not
flagged just for being high-entropy.

Model: Isolation Forest trained on benign transitions only (no attack data
is needed for training), threshold = a high quantile of benign scores.
"""
import math
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ["novelty", "log_size_ratio", "ent_new", "d_ent", "hi_new", "d_hi",
            "b64_new", "chi_new", "d_chi", "header_changed", "ent_max_new"]


def _wavg(vals, w):
    w = np.asarray(w, float)
    return float(np.dot(vals, w) / w.sum()) if w.sum() else 0.0


def _profile(m):
    s = np.array(m.sketches, float) if m.sketches else np.zeros((1, 4))
    w = m.lengths or [1]
    return [_wavg(s[:, j], w) for j in range(4)]


def transition_features(prev, cur):
    prev_tags = set(prev.tags)
    new_idx = [i for i, t in enumerate(cur.tags) if t not in prev_tags]
    new_bytes = sum(cur.lengths[i] for i in new_idx)
    novelty = new_bytes / cur.size if cur.size else 0.0
    if new_idx:
        s = np.array([cur.sketches[i] for i in new_idx], float)
        w = [cur.lengths[i] for i in new_idx]
        ent_n, hi_n, b64_n, chi_n = [_wavg(s[:, j], w) for j in range(4)]
        emax = float(s[:, 0].max())
    else:
        ent_n, hi_n, b64_n, chi_n = _profile(cur)
        emax = ent_n
    pe, ph, pb, pc = _profile(prev)
    return [novelty,
            math.log((cur.size + 1) / (prev.size + 1)),
            ent_n, ent_n - pe, hi_n, hi_n - ph, b64_n, chi_n, chi_n - pc,
            float(prev.header != cur.header), emax]


class ChangeMiner:
    def __init__(self, quantile=0.995, seed=0):
        self.q = quantile
        self.model = IsolationForest(n_estimators=300, contamination="auto", random_state=seed)

    def fit(self, X_benign):
        X = np.asarray(X_benign, float)
        self.model.fit(X)
        self.thr = float(np.quantile(-self.model.score_samples(X), self.q))
        return self

    def score(self, X):
        return -self.model.score_samples(np.asarray(X, float))

    def predict(self, X):
        return self.score(X) > self.thr


class SupervisedMiner:
    """Gradient-boosted classifier trained on benign transitions plus attack
    transitions that we simulate on TRAINING-period files only. The decision
    threshold is set on out-of-fold training scores to a target benign FPR."""

    def __init__(self, target_fpr=0.005, seed=0):
        self.target_fpr, self.seed = target_fpr, seed

    def _new(self):
        from sklearn.ensemble import HistGradientBoostingClassifier
        return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, class_weight="balanced",
                                              random_state=self.seed)

    def fit(self, X, y):
        from sklearn.model_selection import cross_val_predict, StratifiedKFold
        X, y = np.asarray(X, float), np.asarray(y)
        oof = cross_val_predict(self._new(), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=self.seed),
                                method="predict_proba")[:, 1]
        # floor at 0.5 so the threshold cannot collapse to ~0 when training
        # benign scores are all near zero (that would not transfer to new data)
        self.thr = max(float(np.quantile(oof[y == 0], 1 - self.target_fpr)), 0.5)
        self.model = self._new().fit(X, y)
        return self

    def score(self, X):
        return self.model.predict_proba(np.asarray(X, float))[:, 1]

    def predict(self, X):
        return self.score(X) > self.thr


# ---------- baselines ----------
def baseline_entropy(cur, thr=7.5):
    """Whole-file entropy threshold (classic file-entropy detector)."""
    return _profile(cur)[0] > thr


def baseline_entropy_delta(prev, cur, thr=1.0):
    return _profile(cur)[0] - _profile(prev)[0] > thr
