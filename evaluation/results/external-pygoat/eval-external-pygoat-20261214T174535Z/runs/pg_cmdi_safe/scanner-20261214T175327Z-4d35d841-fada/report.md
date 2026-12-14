# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T175327Z-4d35d841-fada`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_cmdi_safe` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `4d35d8418c743969` content hash `2620da2701606d78…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:52:54+00:00, elapsed 33.8s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 6 raw results, 30.4s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | command_injection | low | `app.py:2` | B404 blacklist | bandit B404 | valid |
| not_investigated | debug_mode | high | `app.py:8` | avoid_hardcoded_config_SECRET_KEY | semgrep python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY | valid |
| not_investigated | hardcoded_secret | low | `app.py:8` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | command_injection | low | `app.py:26` | B603 subprocess_without_shell_equals_true | bandit B603 | valid |
| not_investigated | debug_mode | high | `app.py:49` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:49` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:49` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
