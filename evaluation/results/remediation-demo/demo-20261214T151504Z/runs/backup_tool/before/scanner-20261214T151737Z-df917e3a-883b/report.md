# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T151737Z-df917e3a-883b`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/backup_tool` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `df917e3a10be5133` content hash `a75d7bb10966e932…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:17:11+00:00, elapsed 25.9s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 3 raw results, 20.6s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | command_injection | low | `backup.py:4` | B404 blacklist | bandit B404 | valid |
| not_investigated | command_injection | high | `backup.py:22` | B602 subprocess_popen_with_shell_equals_true | bandit B602 | valid |
| not_investigated | command_injection | low | `backup.py:27` | B603 subprocess_without_shell_equals_true | bandit B603 | valid |
| not_investigated | other | high | `backup.py:36` | B202 tarfile_unsafe_members | bandit B202 | valid |
