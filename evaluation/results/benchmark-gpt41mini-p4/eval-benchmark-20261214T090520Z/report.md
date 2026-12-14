# Evaluation results — dataset `benchmark`

Run at 20261214T090520Z UTC. Provider `openai_compatible`, model `gpt-4.1-mini`.

## Mode scanner

Runs scored 40/40 (failed/blocked 0, partial 0); abstentions 0; evidence valid 1/1; elapsed 868.53s; tokens n/a

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 0 | 0 (+0) | 13 | 10 | n/a | 0.00 | n/a |
| path_traversal | 21 | 0 | 1 (+0) | 10 | 10 | 0.00 | 0.00 | n/a |
| ALL | 44 | 0 | 1 (+0) | 23 | 20 | 0.00 | 0.00 | n/a |

## Mode llm

Runs scored 120/120 (failed/blocked 0, partial 0); abstentions 20; evidence valid 44/44; elapsed 545.77s; tokens 180735

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 5 | 2 (+0) | 11 | 5 | 0.71 | 0.50 | 0.59 |
| path_traversal | 21 | 5 | 1 (+0) | 10 | 5 | 0.83 | 0.50 | 0.62 |
| ALL | 44 | 10 | 3 (+0) | 21 | 10 | 0.77 | 0.50 | 0.61 |

F1 over 3 repeats: mean 0.67, stdev 0.06

## Mode combined

Runs scored 120/120 (failed/blocked 0, partial 0); abstentions 11; evidence valid 23/23; elapsed 1813.92s; tokens 1802772

| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| missing_object_authorization | 23 | 3 | 0 (+0) | 13 | 7 | 1.00 | 0.30 | 0.46 |
| path_traversal | 21 | 5 | 0 (+0) | 11 | 5 | 1.00 | 0.50 | 0.67 |
| ALL | 44 | 8 | 0 (+0) | 24 | 12 | 1.00 | 0.40 | 0.57 |

F1 over 3 repeats: mean 0.53, stdev 0.06
