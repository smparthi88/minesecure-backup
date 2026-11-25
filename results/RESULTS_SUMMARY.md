# First-run results (2026-11-19, seed 7)

## 1. Storage (929 MB raw, 220 real snapshots)
| Method | Stored MB | Dedup ratio |
|---|---|---|
| File-level hash dedup (original proposal idea) | 207.6 | 4.48x |
| Fixed-size 8 KB chunks | 200.7 | 4.63x |
| **CDC (ours)** | 126.3 | **7.36x** |
| **CDC + encryption (ours, incl. GCM tags)** | 126.7 | **7.33x** |
Encryption costs only 0.3% extra storage. Biggest gain on office files (pandoc: 3.39x -> 8.19x).

## 2. Ransomware detection (time split: train = first 70% of history, test = last 30%)
Test: 5,166 real benign changes (737 high-entropy office/image files) + 7,500 simulated attacks.
| Method | FPR | FPR on docx/pptx/png | Recall | F1 |
|---|---|---|---|---|
| Whole-file entropy > 7.5 | 13.7% | 95.8% | 38.7% | 0.523 |
| Entropy delta > 1 bit | 0.1% | 0.1% | 82.1% | 0.901 |
| Ours, unsupervised (Isolation Forest) | 1.5% | 10.0% | 55.2% | 0.707 |
| **Ours, supervised miner** | **0.0%** | **0.0%** | **100%** | **1.000** |
Recall by family for the best baseline (entropy delta): intermittent 73%, base64 75%.

**Unseen ransomware family (leave-one-family-out):** recall 87.6-100% at FPR <= 0.1% (baseline 73-90%).
**Unseen repository (leave-one-repo-out):** F1 0.998-1.000 on every repo.

**Ablation:** dedup metadata alone gives 39% recall; sketches alone raise high-entropy FPR to 16%.
The combination is what works. History-relative and windowed-entropy features added nothing measurable here (report honestly).

## 3. Restore-point selection (50% of files encrypted mid-test, attack persists)
| Method | Files correct | Encrypted files restored | Legit updates lost |
|---|---|---|---|
| Latest snapshot | 65.1% | 100% | 0% |
| Snapshot rollback (dedup-ratio detector) | 62.4% | 20.0% | 46.8% |
| Per-file entropy | 91.7% | 16.1% | 2.8% |
| **Ours (per-file mined)** | **100%** | **0%** | **0.1%** |

## 4. Need-based trigger vs daily backup (last 2 years of real commit logs)
Backups saved vs daily: 20-97%. Data-at-risk vs daily: lower in 4/5 repos (0.04x-0.83x), **higher in jekyll (1.45x)**.
Vs periodic with the same number of backups: 90-99.9% less data-at-risk.

## 5. Security / correctness checks
Byte-exact round trip of 2,879 encrypted files: PASS. Cross-client dedup: PASS. PoW honest: PASS, cheater: REJECTED.
Throughput (2 cores): CDC 5.8 MB/s, sketch 71 MB/s, AES-GCM 1,541 MB/s. **Key server v2 (CRT + GMP + one batched request per file): 897 keys/s vs 40 keys/s plain (22x), byte-identical keys; end-to-end first-time ingestion 7.4 MB/s (was 1.0 MB/s).** See keyserver_bench.json.

## Caveats before writing
- Results near 100% need a harder test: real ransomware-encrypted files (e.g. NapierOne dataset) and live department data.
- Benign data are software repos; live office-document data from real users is needed.
- Key server: done (v2, 22x). Chunker is now the slowest stage.

---
# Leakage-free protocol (2026-11-23) — supersedes the detection/restore numbers above

Split per repo by time: train 60% / validation 20% / test 20%. Attack examples generated
separately per split (different seeds). Model family, feature set and threshold chosen on
VALIDATION only (results/validation_model_selection.csv), frozen and committed
(results/frozen_config.json, commit 1479cd8) BEFORE the single test run (results/test_run.json).
Chunker and sketch are now identical to the live agent (tests/test_consistency.py).

Selected on validation: Random Forest, all 11 features (tie with gradient boosting).
Isolation Forest (unsupervised) was clearly weaker on validation (F1 0.53-0.71).

## Test detection (3,477 real benign changes incl. 566 office/image files; 7,500 simulated attacks), 95% bootstrap CI
| Method | FPR | FPR docx/pptx/png | Recall | F1 |
|---|---|---|---|---|
| Entropy > 7.5 | 15.5% [14.3, 16.7] | 95.2% | 39.8% | 0.541 [0.530, 0.553] |
| Entropy delta > 1 | 0.14% [0.03, 0.28] | 0.18% | 80.8% | 0.893 [0.888, 0.899] |
| **Ours (frozen RF)** | **0.12% [0.03, 0.23]** | **0.0%** | **99.97%** | **0.9996 [0.9993, 0.9999]** |

## Unseen ransomware family (family removed from training)
full 99.9%, stripe16 100%, header 100%, intermittent 97.3%, **base64 82.3%** (baseline 72-89%). FPR 0.1%.
Honest weakness: base64-encoded ransomware is the hardest unseen family.

## Unseen repository: F1 0.998-1.000, FPR 0-0.5% on every repo.

## Restore, 225 scenarios (5 repos x 3 seeds x 3 victim fractions {10,50,90%} x 5 families), mean [95% CI]
| Method | Files correct | Encrypted files restored | Legit updates lost |
|---|---|---|---|
| Latest snapshot | 62.8% [59.6, 65.9] | 100% | 0% |
| Snapshot rollback (dedup-ratio) | 74.0% [71.7, 76.1] | 38.7% [32.0, 44.9] | 36.3% [32.3, 40.6] |
| Per-file entropy | 75.6% [73.0, 78.1] | 60.8% [56.6, 64.7] | 2.6% [2.0, 3.3] |
| **Ours** | **99.87% [99.84, 99.89]** | **0.01%** | **0.09% [0.07, 0.12]** |

---
# External test: NapierOne original files (2026-11-24), frozen model, no re-tuning
707 real files (100 each doc, docx, xls, xlsx, ppt, pptx; 107 pdf), never seen in training.
Benign = 707 hard "overwrite" transitions (file replaced by another real file of the same type).
Attacks = 3,535 (5 simulated families on each file).
| Method | FPR | Recall | F1 |
|---|---|---|---|
| Entropy > 7.5 | 44.8% | 54.0% | 0.663 |
| Entropy delta > 1 | 8.9% | 22.5% | 0.362 |
| **Ours (frozen)** | **0.0%** | **99.97%** | **0.9999** |
Per type: FPR 0% on all 7 types; recall >= 99% on every type and family.
Note: attacks are still simulated; files encrypted by REAL ransomware (NapierOne strain subsets) are the next test.

---
# REAL ransomware test: NapierOne strain subsets (2026-11-24), frozen model, no re-tuning
7 live strains (Dharma, Maze, Netwalker, NotPetya, Phobos, Ryuk, Sodinokibi) encrypting real
doc/docx/xls/xlsx/ppt/pptx/pdf files; each matched to its NapierOne original by sequence number.
Ground truth "attacked": differs from original AND (a ciphertext-like 512-B window, entropy >= 7, or
original header destroyed). 614 attacked files; 2 NotPetya files left essentially untouched (not flagged).

| Method | Recall on 614 real-ransomware files |
|---|---|
| Entropy > 7.5 | 85.7% |
| Entropy delta > 1 | 28.5% |
| **Ours (frozen)** | **99.0% (608/614)**; 100% on docx, xls, xlsx, pptx, pdf; 94.3% on doc |
Per strain: NotPetya 100%, all others 98.8%. False alarm on NapierOne benign overwrites: 0% (earlier test).

All 6 misses are the same file (0010-doc.doc, one per strain): fully encrypted (entropy 8.0, header
destroyed) but 13% SMALLER than the original we hold, score 0.487 vs threshold 0.5. Cause: our attack
simulator never shrinks files, so the model learned "file shrank => benign". Limitation to report;
future work: add a compress-then-encrypt family to the simulator (must be evaluated on NEW data).
