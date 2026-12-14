# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T111744Z-a803babf-ae32`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T11:17:15+00:00, elapsed 28.2s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 22.2s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.3s
- Coverage: 7/7 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `crm/context.py:22` | is function without parentheses | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
