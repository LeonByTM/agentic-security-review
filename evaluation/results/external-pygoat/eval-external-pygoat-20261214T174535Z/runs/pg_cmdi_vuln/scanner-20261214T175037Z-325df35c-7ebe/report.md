# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T175037Z-325df35c-7ebe`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_cmdi_vuln` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `325df35c68075f51` content hash `0b30c174b65122ed…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:50:17+00:00, elapsed 20.2s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 6 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 10 raw results, 17.7s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | command_injection | low | `app.py:2` | B404 blacklist | bandit B404 | valid |
| not_investigated | debug_mode | high | `app.py:5` | avoid_hardcoded_config_SECRET_KEY | semgrep python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY | valid |
| not_investigated | hardcoded_secret | low | `app.py:5` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | command_injection | high | `app.py:21` | B602 subprocess_popen_with_shell_equals_true | bandit B602 | valid |
| not_investigated | code_execution | medium | `app.py:33` | user eval | semgrep python.django.security.injection.code.user-eval | valid |
| not_investigated | debug_mode | high | `app.py:44` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:44` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:44` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
