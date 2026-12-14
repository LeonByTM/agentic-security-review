# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T150103Z-5f564355-f74a`
- Status: **completed** — all scanners completed
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-m3a7_q0g/backup_tool` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `5f564355745da965` content hash `bd85657838359e7f…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:00:40+00:00, elapsed 22.9s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 6 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 18.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | command_injection | low | `backup.py:4` | B404 blacklist | bandit B404 | valid |
| not_investigated | command_injection | low | `backup.py:21` | B603 subprocess_without_shell_equals_true | bandit B603 | valid |
| not_investigated | command_injection | low | `backup.py:26` | B603 subprocess_without_shell_equals_true | bandit B603 | valid |
| not_investigated | other | high | `backup.py:45` | B202 tarfile_unsafe_members | bandit B202 | valid |
