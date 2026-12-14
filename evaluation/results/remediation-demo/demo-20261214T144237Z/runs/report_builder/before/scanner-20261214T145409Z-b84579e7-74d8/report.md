# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T145409Z-b84579e7-74d8`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/report_builder` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b84579e7e89df232` content hash `aa6ec6e6a39cd71a…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:53:44+00:00, elapsed 24.8s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 19.3s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | unsafe_deserialization | medium | `reports.py:8` | B506 yaml_load | bandit B506 | valid |
| not_investigated | code_execution | medium | `reports.py:25` | B307 blacklist | bandit B307 | valid |
