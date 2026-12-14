# Statistics for `evaluation/results/benchmark-primary-stock/eval-benchmark-20261214T102400Z` (repeat 0)

95 % Wilson score intervals; counts in brackets. Instance-level only (unmatched scanner findings are not included). Failed/blocked runs excluded.

| Mode | Category | TP | FP | TN | FN | Recall [95 % CI] | Precision [95 % CI] | FP rate [95 % CI] |
|---|---|---|---|---|---|---|---|---|
| A scanners | missing_object_authorization | 0 | 0 | 13 | 10 | 0.00 [0.00, 0.28] (0/10) | n/a (0/0) | 0.00 [0.00, 0.23] (0/13) |
| A scanners | path_traversal | 0 | 1 | 10 | 10 | 0.00 [0.00, 0.28] (0/10) | 0.00 [0.00, 0.79] (0/1) | 0.09 [0.02, 0.38] (1/11) |
| A scanners | ALL | 0 | 1 | 23 | 20 | 0.00 [0.00, 0.16] (0/20) | 0.00 [0.00, 0.79] (0/1) | 0.04 [0.01, 0.20] (1/24) |
| B LLM-only | missing_object_authorization | 6 | 2 | 11 | 4 | 0.60 [0.31, 0.83] (6/10) | 0.75 [0.41, 0.93] (6/8) | 0.15 [0.04, 0.42] (2/13) |
| B LLM-only | path_traversal | 6 | 2 | 9 | 4 | 0.60 [0.31, 0.83] (6/10) | 0.75 [0.41, 0.93] (6/8) | 0.18 [0.05, 0.48] (2/11) |
| B LLM-only | ALL | 12 | 4 | 20 | 8 | 0.60 [0.39, 0.78] (12/20) | 0.75 [0.51, 0.90] (12/16) | 0.17 [0.07, 0.36] (4/24) |
| C agent | missing_object_authorization | 2 | 0 | 13 | 8 | 0.20 [0.06, 0.51] (2/10) | 1.00 [0.34, 1.00] (2/2) | 0.00 [0.00, 0.23] (0/13) |
| C agent | path_traversal | 4 | 0 | 11 | 6 | 0.40 [0.17, 0.69] (4/10) | 1.00 [0.51, 1.00] (4/4) | 0.00 [0.00, 0.26] (0/11) |
| C agent | ALL | 6 | 0 | 24 | 14 | 0.30 [0.15, 0.52] (6/20) | 1.00 [0.61, 1.00] (6/6) | 0.00 [0.00, 0.14] (0/24) |

## Paired comparison (correct = TP or TN on the same instance)

| Comparison | Instances | Both correct | Only first correct | Only second correct | Both wrong | Exact McNemar p |
|---|---|---|---|---|---|---|
| A scanners vs B LLM-only | 44 | 19 | 4 | 13 | 8 | 0.049 |
| A scanners vs C agent | 44 | 23 | 0 | 7 | 14 | 0.016 |
| B LLM-only vs C agent | 44 | 25 | 7 | 5 | 7 | 0.774 |

Small n: with 20 instances per category these intervals are wide; differences whose interval overlap is large are not evidence of a real difference.
