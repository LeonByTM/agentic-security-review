# Exploratory remediation on mode-C confirmed findings

Not part of the frozen protocol (D-013); exploratory, n is small. Labels were not in model context.

Run: `evaluation/results/benchmark-primary-stock/eval-benchmark-20261214T102400Z` repeat 0. Confirmed findings: 8. Patches proposed: 5/8. Verified in sandbox: 0/8.

| case | category | TP | proposal | verification | reason |
|---|---|---|---|---|---|
| a09 | missing_object_authorization | True | proposed | not_verified | the regression test fails on both the original and the patched copy (test or patch wrong) |
| a11 | missing_object_authorization | True | proposed | not_verified | the regression test fails on both the original and the patched copy (test or patch wrong) |
| a11 | missing_object_authorization | True | proposed | not_verified | the regression test fails on both the original and the patched copy (test or patch wrong) |
| p03 | path_traversal | True | rejected | not_verified | no applicable patch proposal |
| p08 | path_traversal | True | proposed | failed | the targeted regression test fails on the patched copy |
| p09 | path_traversal | True | proposed | not_verified | the regression test fails on both the original and the patched copy (test or patch wrong) |
| p11 | path_traversal | True | rejected | not_verified | no applicable patch proposal |
| p15 | missing_object_authorization | False | rejected | not_verified | no applicable patch proposal |

## Why nothing was verified (from the stored test output)

- 3 proposals rejected by the strict diff parser: the model's hunks had no unchanged context line, so their
  position could not be checked (p03, p11, p15). Rejecting such hunks is a deliberate safety rule (SEC-016 review).
- 3 environment problems, not fix quality: the case needs `flask_jwt_extended`, which is not installed (a09), or
  reads a required environment variable at import time, which the scrubbed sandbox environment does not set (a11 ×2).
- 1 generated test was wrong: it failed on both copies (p09).
- 1 failed: after the patch, a legitimate request in the generated test was refused (p08: 400 instead of 201). Either
  the patch is too strict or the test is wrong; the verifier cannot tell and reports `failed`.

Reading: the patch generator proposes something for most confirmed findings, but automatic verification on unfamiliar
code is the bottleneck: it needs the project's dependencies and configuration, and a correct generated test. No
prompt or code was changed after looking at these benchmark results.
