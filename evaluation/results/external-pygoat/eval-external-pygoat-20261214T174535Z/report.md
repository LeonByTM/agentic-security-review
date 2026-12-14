# Evaluation results — dataset `external-pygoat`

Run at 20261214T174535Z UTC. Provider `openai_compatible`, model `gpt-4.1-mini`.

> Development/demo data — not a held-out benchmark. Do not report as final results.

## Mode scanner

Runs scored 10/10 (failed/blocked 0, partial 0); abstentions 0; evidence valid 13/13; elapsed 278.38s; tokens n/a

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| path_traversal | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| ssrf | 2 | 1 | 1 (+0) | 0 | 0 | 0.50 | 1.00 | 0.67 |
| command_injection | 2 | 1 | 1 (+2) | 0 | 0 | 0.25 | 1.00 | 0.40 |
| code_execution | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| sql_injection | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| weak_crypto | 4 | 2 | 0 (+0) | 2 | 0 | 1.00 | 1.00 | 1.00 |
| unsafe_deserialization | 2 | 1 | 0 (+2) | 1 | 0 | 0.33 | 1.00 | 0.50 |
| ALL | 16 | 7 | 2 (+4) | 6 | 1 | 0.54 | 0.88 | 0.67 |

## Mode llm

Runs scored 30/30 (failed/blocked 0, partial 0); abstentions 0; evidence valid 6/6; elapsed 274.52s; tokens 59095

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| path_traversal | 2 | 1 | 1 (+0) | 0 | 0 | 0.50 | 1.00 | 0.67 |
| ssrf | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| command_injection | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| code_execution | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| sql_injection | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| weak_crypto | 4 | 0 | 0 (+0) | 2 | 2 | n/a | 0.00 | n/a |
| unsafe_deserialization | 2 | 0 | 0 (+0) | 1 | 1 | n/a | 0.00 | n/a |
| ALL | 16 | 1 | 1 (+0) | 7 | 7 | 0.50 | 0.12 | 0.20 |

F1 over 3 repeats: mean 0.20, stdev 0.00

## Mode combined

Runs scored 30/30 (failed/blocked 0, partial 0); abstentions 0; evidence valid 33/33; elapsed 1085.44s; tokens 655109

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| path_traversal | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| ssrf | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| command_injection | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| code_execution | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| sql_injection | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| weak_crypto | 4 | 2 | 0 (+0) | 2 | 0 | 1.00 | 1.00 | 1.00 |
| unsafe_deserialization | 2 | 1 | 0 (+0) | 1 | 0 | 1.00 | 1.00 | 1.00 |
| ALL | 16 | 8 | 0 (+0) | 8 | 0 | 1.00 | 1.00 | 1.00 |

F1 over 3 repeats: mean 1.00, stdev 0.00
