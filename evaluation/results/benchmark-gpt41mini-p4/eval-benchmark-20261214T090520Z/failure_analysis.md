# Failure analysis — `eval-benchmark-20261214T090520Z`

Ground truth: `evaluation/benchmark/ground_truth.json` (label review: pending_owner_review). Matching tolerance ±5 lines. Counts below are summed over all repeats.

## Mode scanner

Runs 40; TP 0 (counting `uncertain` as positive: 0); median tokens/run n/a; median seconds/run 20.8; stop reasons n/a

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

Runs 120; TP 35 (counting `uncertain` as positive: 53); median tokens/run 1459.0; median seconds/run 5.1; stop reasons n/a

| Outcome | Category | Single/cross | What the run produced at the location | Count |
|---|---|---|---|---|
| FN | missing_object_authorization | cross | uncertain | 12 |
| FN | missing_object_authorization | single | uncertain | 2 |
| FN | path_traversal | cross | no finding at location | 1 |
| FN | path_traversal | cross | uncertain | 5 |
| FN | path_traversal | single | no finding at location | 5 |
| FP | missing_object_authorization | cross | confirmed | 6 |
| FP | path_traversal | cross | confirmed | 3 |

Repeat 0, per instance:

| Instance | Category | Single/cross | Outcome | Produced |
|---|---|---|---|---|
| a06#2 | missing_object_authorization | single | FN | uncertain |
| a08#2 | missing_object_authorization | cross | FN | uncertain |
| a14#1 | missing_object_authorization | cross | FN | uncertain |
| a17#1 | missing_object_authorization | cross | FP | confirmed |
| a18#1 | missing_object_authorization | cross | FN | uncertain |
| a19#1 | missing_object_authorization | cross | FP | confirmed |
| a20#1 | missing_object_authorization | cross | FN | uncertain |
| p09#1 | path_traversal | cross | FN | uncertain |
| p13#1 | path_traversal | cross | FN | no finding at location |
| p15#1 | path_traversal | cross | FN | uncertain |
| p17#1 | path_traversal | single | FN | no finding at location |
| p18#1 | path_traversal | cross | FP | confirmed |
| p19#1 | path_traversal | single | FN | no finding at location |

## Mode combined

Runs 120; TP 22 (counting `uncertain` as positive: 27); median tokens/run 13530; median seconds/run 10.6; stop reasons {'concluded_at_budget': 90, 'concluded': 60}

| Outcome | Category | Single/cross | What the run produced at the location | Count |
|---|---|---|---|---|
| FN | missing_object_authorization | cross | dismissed | 7 |
| FN | missing_object_authorization | cross | dismissed/uncertain | 2 |
| FN | missing_object_authorization | cross | no finding at location | 6 |
| FN | missing_object_authorization | single | dismissed | 1 |
| FN | missing_object_authorization | single | no finding at location | 6 |
| FN | missing_object_authorization | single | uncertain | 1 |
| FN | path_traversal | cross | dismissed | 4 |
| FN | path_traversal | cross | dismissed/uncertain | 1 |
| FN | path_traversal | cross | no finding at location | 3 |
| FN | path_traversal | single | dismissed | 6 |
| FN | path_traversal | single | uncertain | 1 |

Repeat 0, per instance:

| Instance | Category | Single/cross | Outcome | Produced |
|---|---|---|---|---|
| a06#2 | missing_object_authorization | single | FN | no finding at location |
| a08#2 | missing_object_authorization | cross | FN | no finding at location |
| a11#2 | missing_object_authorization | cross | FN | dismissed |
| a14#1 | missing_object_authorization | cross | FN | dismissed |
| a15#1 | missing_object_authorization | single | FN | no finding at location |
| a18#1 | missing_object_authorization | cross | FN | no finding at location |
| a20#1 | missing_object_authorization | cross | FN | dismissed |
| p02#1 | path_traversal | single | FN | dismissed |
| p05#1 | path_traversal | cross | FN | dismissed |
| p13#1 | path_traversal | cross | FN | no finding at location |
| p15#1 | path_traversal | cross | FN | dismissed/uncertain |
| p19#1 | path_traversal | single | FN | dismissed |

