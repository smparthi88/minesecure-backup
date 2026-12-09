# MineSecure-Backup

**Mining-Driven Secure Deduplicated Backup with Ransomware-Aware Restore Point Selection**

Reference implementation and fully reproducible experiments for the paper.

Archived on Mendeley Data: https://doi.org/10.17632/g7m59pc98z.1

## What it does

| Module | File | Idea |
|---|---|---|
| Content-defined chunking + dedup | `minesecure/core/` | FastCDC chunks, SHA-256 fingerprints, versioned manifests |
| Server-aided MLE | `minesecure/crypto/mle.py` | RSA-blind OPRF key server (DupLESS-style) + deterministic AES-GCM, resists brute-force on convergent encryption, keeps cross-user dedup |
| Proof-of-Ownership | `minesecure/crypto/pow.py` | Merkle-tree challenge before client-side dedup |
| Client sketch | `minesecure/mining/sketch.py` | Quantised per-chunk entropy / windowed entropy / base64 ratio / chi-square, computed before encryption |
| Change miner | `minesecure/mining/detector.py` | Classifies each file-version transition as benign or ransomware using only server-held metadata (dedup novelty, size, header, sketches) |
| Restore selector | `minesecure/mining/restore.py` | Per-file last-clean version (not whole-snapshot rollback) |
| Need-based trigger | `minesecure/mining/trigger.py` | Learns session gap and change-mass threshold from activity logs instead of a fixed period |

## Data (all real, all public)

Version histories of 5 GitHub repositories (flask, requests, jekyll, python-docx, pandoc):
220 snapshots, ~78k file-versions, 929 MB raw, including 148 docx / 120 pptx / 54 odt office files
with real edit histories, plus 31,288 commit activity records for the trigger study.
Ransomware behaviour (full, intermittent skip-step, 16-byte striping, header-only, base64-encoded,
all with random key footers) is reproduced with AES-CTR on our own copies; no malware is used.

## Reproduce

```bash
pip install -r requirements.txt

# 1. Public data: version histories of five GitHub repositories
for r in pallets/flask psf/requests jekyll/jekyll python-openxml/python-docx jgm/pandoc; do
  git clone --no-checkout https://github.com/$r.git data/$(basename $r); done
mv data/python-docx data/pydocx

# 2. Build the file-version dataset
python -I experiments/build_dataset.py data data/snapshots.pkl

# 3. Storage, encryption, baselines and trigger experiments
python -I experiments/run_all.py data/snapshots.pkl results

# 4. Leakage-free protocol: model selection on validation, then ONE frozen test run
python -I experiments/protocol.py select
python -I experiments/protocol.py test

# 5. External tests on NapierOne (download from its authors)
python -I experiments/external_napierone.py <napierone_originals_dir>
python -I experiments/real_ransomware.py <napierone_originals_dir> <strain_zip> [<strain_zip> ...]

# 6. Key-server benchmark (CRT + GMP + batching)
python experiments/keyserver_bench.py 1000

# 7. Live laptop study: run the agent (agent/HOW_TO_USE.txt), then
python experiments/live_section68.py <MineSecure_Data folder> 2026-12-08
```

All random seeds are fixed. Every table and figure in the paper is produced in `results/`
(summary: `results/RESULTS_SUMMARY.md`). No malware is executed: ransomware behaviour is
reproduced by encrypting copies of public files, and NapierOne strain archives are read only as data.

## Paper

`paper/build_docx.py` builds the Word manuscript; `paper/latex/` holds the elsarticle LaTeX source.
