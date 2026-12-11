# GNN extension: results (held-out temporal test split)

Graphs: {'train': 499, 'val': 176, 'test': 220}; campaign fractions [0.02, 0.05, 0.2, 1.0].

## Node level

| metric | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| F1 | 0.9992 | 0.9994 | 0.9995 | 0.9986 |
| FPR | 0.0012 | 0.0007 | 0.0005 | 0.0019 |
| FPR_clean_backups | 0.0014 | 0.0003 | 0.0000 | 0.0017 |
| FPR_attacked_backups | 0.0011 | 0.0008 | 0.0007 | 0.0020 |
| FPR_office | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| recall | 1.0000 | 0.9998 | 0.9997 | 0.9998 |
| recall_full | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| recall_intermittent | 1.0000 | 0.9992 | 0.9988 | 0.9996 |
| recall_stripe16 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| recall_header | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| recall_base64 | 1.0000 | 1.0000 | 1.0000 | 0.9996 |
| recall_f0.02 | 1.0000 | 0.9969 | 0.9969 | 0.9984 |
| recall_f0.05 | 1.0000 | 1.0000 | 0.9994 | 1.0000 |
| recall_f0.2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| recall_f1.0 | 1.0000 | 1.0000 | 1.0000 | 0.9998 |

## Backup level

| metric | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| backup_false_alarm | 0.1136 | 0.0227 | 0.0000 | 0.1364 |
| backup_detection | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| backup_detection_f0.02 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| backup_detection_f0.05 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| backup_detection_f0.2 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| backup_detection_f1.0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |

## Leave-one-family-out recall

| family | rf_node | rf_context | sign_rf | sign_hgb |
|---|---|---|---|---|
| full | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| intermittent | 0.9802 | 0.9810 | 0.9763 | 0.9911 |
| stripe16 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| header | 1.0000 | 1.0000 | 0.9994 | 1.0000 |
| base64 | 0.7491 | 0.6362 | 0.4121 | 0.8753 |
