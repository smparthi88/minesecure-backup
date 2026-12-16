# Robustness study (paper Section 6.10)

Rounds (each selected on validation only, frozen in git, tested once):
- v2 (frozen a42ad26, results 2e6df87): 10 attack families, entropy-classifier and dedup-ratio baselines. Found that
  every change-miner variant missed header/size-preserving (damage) attacks.
- v3 (frozen 392e6c1, results 8cf72b9): training attacks keep the first 512 B / 4 KB and drop the footer with p = 1/2.
  Fresh test set: 3,477 benign, 15,000 standard, 7,457 stealth, 7,278 damage attacks.

| Detector | FPR % | FPR office % | Recall std % | Recall stealth % |
|---|---|---|---|---|
| v1 change miner | 0.12 | 0.0 | 76.5 | 0.0 |
| v2 change miner | 0.55 | 0.0 | 99.97 | 0.0 |
| v3 change miner | 1.41 | 4.1 | 99.86 | 98.98 |
| entropy classifier (v3 data) | 3.71 | 21.2 | 98.48 | 95.20 |
| entropy increase > 1 bit | 0.14 | 0.2 | 64.0 | 44.9 |

External (v3): real ransomware 98.7% (614 files), NapierOne overwrite FPR 8.6%. Restore (225 scenarios): 99.25% correct,
0.89% legitimate updates lost. Files: results/v3/test_v3.json, external_v3.json, restore_v3.json; code: experiments/v2/.
