# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T112545Z-cd875bbc-4ab4`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a17` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `cd875bbc5bc36e08` content hash `0c8e3a82b61b9df2…`, 5 Python files, 0 skipped
- Started 2026-12-14T11:25:16+00:00, elapsed 29.8s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 22.8s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.6s
- Coverage: 5/5 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `projects/queries.py:12` | is function without parentheses | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
