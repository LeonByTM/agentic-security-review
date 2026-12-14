# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T164543Z-2652ca91-dc19`
- Status: **completed** — all scanners completed
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/account_service/r3` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `2652ca912c200dac` content hash `55b5562007134033…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:45:21+00:00, elapsed 22.1s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `accounts.py:63` | code after unconditional return | semgrep python.lang.maintainability.code-after-unconditional-return | valid |
