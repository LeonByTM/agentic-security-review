# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T091435Z-7cb5beb2-116c`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a07` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `7cb5beb2bd2775da` content hash `aaa0528aaafcb36e…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:14:13+00:00, elapsed 21.2s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 3 raw results, 16.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `helpdesk.py:29` | return not in function | semgrep python.lang.maintainability.return-not-in-function | valid |
| not_investigated | other | medium | `helpdesk.py:49` | is function without parentheses | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| not_investigated | other | medium | `helpdesk.py:52` | is function without parentheses | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
