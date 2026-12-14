# Failure analysis — `eval-benchmark-20261214T102400Z`

Ground truth: `evaluation/benchmark/ground_truth.json` (label review: accepted_by_owner). Matching tolerance ±5 lines. Counts below are summed over all repeats.

## Mode scanner

Runs 40; TP 0 (counting `uncertain` as positive: 0); median tokens/run n/a; median seconds/run 23.8; stop reasons n/a

| Outcome | Category | Single/cross | What the run produced at the location | Count |
|---|---|---|---|---|
| FN | missing_object_authorization | cross | no finding at location | 6 |
| FN | missing_object_authorization | single | no finding at location | 4 |
| FN | path_traversal | cross | no finding at location | 5 |
| FN | path_traversal | single | no finding at location | 5 |
| FP | path_traversal | single | not_investigated | 1 |

Repeat 0, per instance:

| Instance | Category | Single/cross | Outcome | Produced |
|---|---|---|---|---|
| a02#1 | missing_object_authorization | single | FN | no finding at location |
| a03#1 | missing_object_authorization | cross | FN | no finding at location |
| a06#2 | missing_object_authorization | single | FN | no finding at location |
| a08#2 | missing_object_authorization | cross | FN | no finding at location |
| a09#1 | missing_object_authorization | single | FN | no finding at location |
| a11#2 | missing_object_authorization | cross | FN | no finding at location |
| a14#1 | missing_object_authorization | cross | FN | no finding at location |
| a15#1 | missing_object_authorization | single | FN | no finding at location |
| a18#1 | missing_object_authorization | cross | FN | no finding at location |
| a20#1 | missing_object_authorization | cross | FN | no finding at location |
| p02#1 | path_traversal | single | FN | no finding at location |
| p03#1 | path_traversal | cross | FN | no finding at location |
| p05#1 | path_traversal | cross | FN | no finding at location |
| p07#1 | path_traversal | single | FP | not_investigated |
| p08#1 | path_traversal | single | FN | no finding at location |
| p09#1 | path_traversal | cross | FN | no finding at location |
| p11#1 | path_traversal | single | FN | no finding at location |
| p13#1 | path_traversal | cross | FN | no finding at location |
| p15#1 | path_traversal | cross | FN | no finding at location |
| p17#1 | path_traversal | single | FN | no finding at location |
| p19#1 | path_traversal | single | FN | no finding at location |

## Mode llm

Runs 120; TP 36 (counting `uncertain` as positive: 52); median tokens/run 1444.0; median seconds/run 4.4; stop reasons n/a

| Outcome | Category | Single/cross | What the run produced at the location | Count |
|---|---|---|---|---|
| FN | missing_object_authorization | cross | uncertain | 10 |
| FN | missing_object_authorization | single | uncertain | 3 |
| FN | path_traversal | cross | no finding at location | 6 |
| FN | path_traversal | cross | uncertain | 3 |
| FN | path_traversal | single | no finding at location | 2 |
| FP | missing_object_authorization | cross | confirmed | 5 |
| FP | path_traversal | cross | confirmed | 4 |

Repeat 0, per instance:

| Instance | Category | Single/cross | Outcome | Produced |
|---|---|---|---|---|
| a06#2 | missing_object_authorization | single | FN | uncertain |
| a08#2 | missing_object_authorization | cross | FN | uncertain |
| a17#1 | missing_object_authorization | cross | FP | confirmed |
| a18#1 | missing_object_authorization | cross | FN | uncertain |
| a19#1 | missing_object_authorization | cross | FP | confirmed |
| a20#1 | missing_object_authorization | cross | FN | uncertain |
| p09#1 | path_traversal | cross | FN | no finding at location |
| p13#1 | path_traversal | cross | FN | uncertain |
| p14#1 | path_traversal | cross | FP | confirmed |
| p15#1 | path_traversal | cross | FN | no finding at location |
| p18#1 | path_traversal | cross | FP | confirmed |
| p19#1 | path_traversal | single | FN | no finding at location |

## Mode combined

Runs 120; TP 18 (counting `uncertain` as positive: 26); median tokens/run 15383; median seconds/run 9.8; stop reasons {'concluded_at_budget': 86, 'concluded': 64}

| Outcome | Category | Single/cross | What the run produced at the location | Count |
|---|---|---|---|---|
| FN | missing_object_authorization | cross | dismissed | 8 |
| FN | missing_object_authorization | cross | dismissed/uncertain | 2 |
| FN | missing_object_authorization | cross | no finding at location | 6 |
| FN | missing_object_authorization | single | no finding at location | 6 |
| FN | missing_object_authorization | single | uncertain | 3 |
| FN | path_traversal | cross | dismissed | 4 |
| FN | path_traversal | cross | dismissed/uncertain | 2 |
| FN | path_traversal | cross | no finding at location | 3 |
| FN | path_traversal | cross | uncertain | 1 |
| FN | path_traversal | single | dismissed | 7 |

Repeat 0, per instance:

| Instance | Category | Single/cross | Outcome | Produced |
|---|---|---|---|---|
| a02#1 | missing_object_authorization | single | FN | uncertain |
| a03#1 | missing_object_authorization | cross | FN | dismissed |
| a06#2 | missing_object_authorization | single | FN | no finding at location |
| a08#2 | missing_object_authorization | cross | FN | no finding at location |
| a14#1 | missing_object_authorization | cross | FN | dismissed |
| a15#1 | missing_object_authorization | single | FN | no finding at location |
| a18#1 | missing_object_authorization | cross | FN | no finding at location |
| a20#1 | missing_object_authorization | cross | FN | dismissed |
| p02#1 | path_traversal | single | FN | dismissed |
| p05#1 | path_traversal | cross | FN | dismissed |
| p13#1 | path_traversal | cross | FN | no finding at location |
| p15#1 | path_traversal | cross | FN | dismissed/uncertain |
| p17#1 | path_traversal | single | FN | dismissed |
| p19#1 | path_traversal | single | FN | dismissed |

