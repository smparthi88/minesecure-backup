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
Throughput: CDC 922 MB/s, sketch 71 MB/s, AES-GCM 1,348 MB/s, **key server 47 keys/s (bottleneck, to optimise)**.

## Caveats before writing
- Results near 100% need a harder test: real ransomware-encrypted files (e.g. NapierOne dataset) and live department data.
- Benign data are software repos; live office-document data from real users is needed.
- Key-server throughput must be improved (batching / per-file keys / EC-OPRF).
