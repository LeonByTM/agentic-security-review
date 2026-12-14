# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T180955Z-74df2f75-a91f`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_integrity_safe` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `74df2f7573a3d958` content hash `e9e16a48fc5354fd…`, 1 Python files, 0 skipped
- Started 2026-12-14T18:09:32+00:00, elapsed 22.5s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 6 raw results, 19.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | debug_mode | high | `app.py:8` | avoid_hardcoded_config_SECRET_KEY | semgrep python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY | valid |
| not_investigated | hardcoded_secret | low | `app.py:8` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | other | medium | `app.py:27` | secure set cookie | semgrep python.flask.security.audit.secure-set-cookie | valid |
| not_investigated | other | medium | `app.py:55` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | other | medium | `app.py:57` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | debug_mode | high | `app.py:59` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:59` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:59` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
