# External evaluation: PyGoat labs + safe look-alikes (secondary)

Answers the lecturer's suggestion "evaluation sources: PyGoat and independently created safe look-alikes".

**Status:** secondary evaluation, added on 2026-12-14 **after** the evaluation protocol was frozen (D-013). It does
not change the primary benchmark results; report it as an additional, external-code check.

## Source and licence

- PyGoat (OWASP-style intentionally vulnerable Django/Flask project), <https://github.com/adeyosemanputra/pygoat>,
  commit `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`, MIT licence (copy in `PYGOAT_LICENSE.md`).
- Five self-contained lab apps from `dockerized_labs/`: `ssrf_lab`, `command_injection_lab`, `sql_injection_lab`,
  `crypto_failure_lab`, `software_integrity_lab` (only `app.py`; templates are not needed for static analysis).

## Transformation (both variants)

PyGoat marks its bugs in comments and docstrings ("Intentionally vulnerable", "Lab 2: Python eval() Code Execution"),
which would hand the answer to a language model. All comments and docstrings were removed by an `ast` round-trip
(which also normalises formatting) and one UI string naming the bug class was neutralised. The vulnerable variants
are otherwise unchanged PyGoat code.

## Safe look-alikes (written by the project authors)

Same file, minimal fix per labelled bug: path containment with `realpath` + `commonpath`; HTTPS host allow-list
without redirects; argv list without shell plus domain validation; `ast.literal_eval`; parameterised SQL; salted
PBKDF2 with `hmac.compare_digest` (credentials re-hashed); JSON instead of pickle.

## Labels (`ground_truth.json`)

10 cases, 16 instances (8 vulnerable, 8 safe counterparts): path traversal, SSRF, command injection, code execution
(`eval`), SQL injection, weak password hashing (MD5, SHA-1), unsafe deserialization (pickle). Line numbers were
computed from the code, not typed. Incidental issues present identically in both variants (hard-coded Flask secret
keys, `debug=True`, the unsigned cookie in the crypto lab) are deliberately not labelled; findings on them are
"extra findings", not false positives. Labels were written by the project agent from the source and never enter
model context. **Owner review of the labels is pending.**

## Run

```bash
SEMGREP_CUSTOM_RULES=false python -m security_agent.evaluation evaluation/external_pygoat/ground_truth.json \
  --modes scanner,llm,combined --repeats 3 --provider openai_compatible --out evaluation/results/external-pygoat
```

Same settings as the frozen primary run (stock rules, prompt version unchanged, 3 repeats for B/C).

## Expected difference to the primary benchmark

These are classic, pattern-shaped bugs (`shell=True`, `eval`, f-string SQL, `pickle.loads`, `hashlib.md5`), i.e. the
territory where scanners are strong; the primary benchmark was built around logic bugs (object authorization,
cross-file path flows) where they are weak. Both together show where each approach works.
