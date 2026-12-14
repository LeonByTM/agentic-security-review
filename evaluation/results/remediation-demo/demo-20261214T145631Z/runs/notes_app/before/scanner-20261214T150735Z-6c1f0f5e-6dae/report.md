# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T150735Z-6c1f0f5e-6dae`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/notes_app` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `6c1f0f5e9da2b7ae` content hash `53eed499c6799268…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:07:08+00:00, elapsed 27.3s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 7 raw results, 20.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | sql_injection | medium | `app.py:62` | sql injection db cursor execute | semgrep python.django.security.injection.sql.sql-injection-db-cursor-execute | valid |
| not_investigated | debug_mode | high | `app.py:85` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:85` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:85` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
