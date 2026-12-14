# Backup-graph (GNN) detector: frozen evaluation

Frozen model (chosen on validation only): **rf_context**; seeds [1, 2, 3, 4, 5]; frozen at commit 2c57383.

## Validation (model selection)

| model | node FPR | node F1 | backup false alarm | backup detection |
|---|---|---|---|---|
| rf_node | 0.0006 | 0.9995 | 0.0455 | 1.0000 |
| rf_context | 0.0004 | 0.9995 | 0.0000 | 0.9955 |
| sign_rf | 0.0002 | 0.9995 | 0.0000 | 0.9955 |
| sign_hgb | 0.0008 | 0.9992 | 0.0455 | 1.0000 |

## Test split (mean ± sd over 5 seeds)

| metric | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| node: F1 | 0.9987 ± 0.0004 | 0.9991 ± 0.0003 | 0.9992 ± 0.0002 | 0.9985 ± 0.0004 |
| node: FPR | 0.0016 ± 0.0003 | 0.0009 ± 0.0003 | 0.0008 ± 0.0004 | 0.0019 ± 0.0004 |
| node: FPR_clean_backups | 0.0016 ± 0.0003 | 0.0001 ± 0.0001 | 0.0000 ± 0.0000 | 0.0016 ± 0.0002 |
| node: FPR_attacked_backups | 0.0016 ± 0.0004 | 0.0011 ± 0.0004 | 0.0011 ± 0.0005 | 0.0019 ± 0.0005 |
| node: FPR_office | 0.0000 ± 0.0000 | 0.0000 ± 0.0000 | 0.0000 ± 0.0000 | 0.0000 ± 0.0000 |
| node: recall | 0.9998 ± 0.0001 | 0.9996 ± 0.0003 | 0.9995 ± 0.0003 | 0.9998 ± 0.0001 |
| node: recall_0.02 | 1.0000 ± 0.0000 | 0.9989 ± 0.0015 | 0.9989 ± 0.0015 | 1.0000 ± 0.0000 |
| node: recall_0.05 | 0.9998 ± 0.0004 | 0.9991 ± 0.0012 | 0.9987 ± 0.0016 | 0.9995 ± 0.0007 |
| node: recall_0.2 | 0.9999 ± 0.0001 | 0.9998 ± 0.0002 | 0.9997 ± 0.0003 | 0.9999 ± 0.0001 |
| node: recall_1.0 | 0.9998 ± 0.0001 | 0.9998 ± 0.0002 | 0.9998 ± 0.0001 | 0.9998 ± 0.0001 |
| node: recall_single | 1.0000 ± 0.0000 | 0.9749 ± 0.0261 | 0.9749 ± 0.0261 | 1.0000 ± 0.0000 |
| backup: backup_false_alarm | 0.1136 ± 0.0144 | 0.0091 ± 0.0111 | 0.0000 ± 0.0000 | 0.1273 ± 0.0182 |
| backup: backup_detection | 1.0000 ± 0.0000 | 0.9955 ± 0.0043 | 0.9955 ± 0.0043 | 1.0000 ± 0.0000 |
| backup: backup_detection_0.02 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 |
| backup: backup_detection_0.05 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 |
| backup: backup_detection_0.2 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 |
| backup: backup_detection_1.0 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 |
| backup: backup_detection_single | 1.0000 ± 0.0000 | 0.9749 ± 0.0261 | 0.9749 ± 0.0261 | 1.0000 ± 0.0000 |
| LOFO recall full | 0.9999 ± 0.0002 | 0.9997 ± 0.0003 | 0.9996 ± 0.0002 | 0.9997 ± 0.0003 |
| LOFO recall intermittent | 0.9766 ± 0.0044 | 0.9792 ± 0.0034 | 0.9752 ± 0.0044 | 0.9855 ± 0.0053 |
| LOFO recall stripe16 | 0.9997 ± 0.0005 | 0.9995 ± 0.0007 | 0.9994 ± 0.0007 | 0.9995 ± 0.0008 |
| LOFO recall header | 0.9999 ± 0.0001 | 0.9999 ± 0.0002 | 0.9999 ± 0.0002 | 0.9999 ± 0.0002 |
| LOFO recall base64 | 0.7801 ± 0.0259 | 0.3319 ± 0.2025 | 0.2349 ± 0.1450 | 0.8022 ± 0.0440 |
| clean backups (distinct) | 44 | 44 | 44 | 44 |
| clean backup false alarm 95% CI | [0.050, 0.240] | [0.000, 0.080] | [0.000, 0.080] | [0.064, 0.267] |

## Leave-one-repository-out (all snapshots of the held-out repo; 3 seeds)

| metric | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| mean_F1 | 0.9984 | 0.9987 | 0.9987 | 0.9979 |
| mean_backup_detection | 1.0000 | 0.9947 | 0.9937 | 0.9987 |
| pooled_backup_false_alarm | 0.0975 | 0.0346 | 0.0236 | 0.1148 |
| pooled_clean_backups | 212 | 212 | 212 | 212 |
| backup false alarm 95% CI | [0.066, 0.147] | [0.016, 0.067] | [0.010, 0.054] | [0.077, 0.163] |

## Real ransomware injected into clean test backups (614 files, {'DHARMA': 86, 'MAZE': 86, 'NETWALKER': 86, 'NOTPETYA': 98, 'PHOBOS': 86, 'RYUK': 86, 'SODINOKIBI': 86})

| metric | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| real_file_recall | 0.9913 | 0.9825 | 0.9799 | 1.0000 |
| benign_FPR_in_injected_backups | 0.0012 | 0.0004 | 0.0003 | 0.0012 |
| backup_detection | 0.9989 | 0.9816 | 0.9805 | 1.0000 |
| clean_backup_false_alarm | 0.0909 | 0.0000 | 0.0000 | 0.0909 |
| backup detection, 1 real files | 0.9968 | 0.9448 | 0.9416 | 1.0000 |
| backup detection, 5 real files | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| backup detection, 20 real files | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| recall DHARMA | 0.9904 | 0.9694 | 0.9554 | 1.0000 |
| recall MAZE | 0.9878 | 0.9991 | 1.0000 | 1.0000 |
| recall NETWALKER | 0.9904 | 0.9886 | 0.9921 | 1.0000 |
| recall NOTPETYA | 1.0000 | 0.9712 | 0.9738 | 1.0000 |
| recall PHOBOS | 0.9930 | 0.9572 | 0.9379 | 1.0000 |
| recall RYUK | 0.9869 | 0.9965 | 1.0000 | 1.0000 |
| recall SODINOKIBI | 0.9904 | 0.9956 | 1.0000 | 1.0000 |
