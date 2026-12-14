# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T175555Z-ed58bf48-5293`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_sqli_vuln` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `ed58bf4831da3c07` content hash `2239b9338accbe0e…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:55:31+00:00, elapsed 24.0s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 4 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 9 raw results, 20.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | debug_mode | high | `app.py:6` | avoid_hardcoded_config_SECRET_KEY | semgrep python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY | valid |
| not_investigated | hardcoded_secret | low | `app.py:6` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | sql_injection | medium | `app.py:29` | sql injection db cursor execute | semgrep python.django.security.injection.sql.sql-injection-db-cursor-execute | valid |
| not_investigated | debug_mode | high | `app.py:46` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:46` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:46` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
