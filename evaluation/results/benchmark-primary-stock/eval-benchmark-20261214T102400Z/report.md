# Evaluation results — dataset `benchmark`

Run at 20261214T102400Z UTC. Provider `openai_compatible`, model `gpt-4.1-mini`.

## Mode scanner

Runs scored 40/40 (failed/blocked 0, partial 0); abstentions 0; evidence valid 1/1; elapsed 1075.48s; tokens n/a

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 0 | 0 (+0) | 13 | 10 | n/a | 0.00 | n/a |
| path_traversal | 21 | 0 | 1 (+0) | 10 | 10 | 0.00 | 0.00 | n/a |
| ALL | 44 | 0 | 1 (+0) | 23 | 20 | 0.00 | 0.00 | n/a |

## Mode llm

Runs scored 120/120 (failed/blocked 0, partial 0); abstentions 20; evidence valid 45/45; elapsed 458.25s; tokens 180410

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 6 | 2 (+0) | 11 | 4 | 0.75 | 0.60 | 0.67 |
| path_traversal | 21 | 6 | 2 (+0) | 9 | 4 | 0.75 | 0.60 | 0.67 |
| ALL | 44 | 12 | 4 (+0) | 20 | 8 | 0.75 | 0.60 | 0.67 |

F1 over 3 repeats: mean 0.69, stdev 0.02

## Mode combined

Runs scored 120/120 (failed/blocked 0, partial 0); abstentions 10; evidence valid 20/20; elapsed 1551.92s; tokens 1787824

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 2 | 0 (+0) | 13 | 8 | 1.00 | 0.20 | 0.33 |
| path_traversal | 21 | 4 | 0 (+0) | 11 | 6 | 1.00 | 0.40 | 0.57 |
| ALL | 44 | 6 | 0 (+0) | 24 | 14 | 1.00 | 0.30 | 0.46 |

F1 over 3 repeats: mean 0.46, stdev 0.06
