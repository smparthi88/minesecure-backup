## Section 6.8 live results (2026-11-24 to 2026-12-08, 15 days)

- Files at first scan: 10,929; created later: 1,243; modifications: 24 on 4 active days (median 0/day, max 11); deletions: 4,559
- Storage: 10678.4 MB logical -> file-hash 8705.0 MB (1.23x), CDC 6940.3 MB (1.54x)
- Detection (frozen model, threshold 0.5): FPR 0.00% [0.00, 0.00] on 24 real edits; office/high-entropy FPR 0.00% (n=12); recall 100.0% [100.0, 100.0] on 132 in-memory attacks; F1 1.0000
- Recall by attack: base64 100.0% (n=31), full 100.0% (n=25), header 100.0% (n=23), intermittent 100.0% (n=30), stripe16 100.0% (n=23)
- Trigger (learned on first half, tested on second): 3 backups vs 4 daily; exposure 0.052x daily, 0.051x periodic with the same count
