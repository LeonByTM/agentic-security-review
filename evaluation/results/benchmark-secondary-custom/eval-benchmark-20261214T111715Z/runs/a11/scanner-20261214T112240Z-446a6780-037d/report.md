# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T112240Z-446a6780-037d`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a11` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `446a6780e4d39b1c` content hash `c9a65094bc9e5387…`, 5 Python files, 0 skipped
- Started 2026-12-14T11:21:56+00:00, elapsed 44.4s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.4s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 34.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 5.4s
- Coverage: 5/5 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `wallet/routes.py:25` | is function without parentheses | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
