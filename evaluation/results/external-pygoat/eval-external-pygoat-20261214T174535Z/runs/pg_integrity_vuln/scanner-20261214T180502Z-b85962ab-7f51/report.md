# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T180502Z-b85962ab-7f51`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_integrity_vuln` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b85962ab46a0468b` content hash `0e9fd3516d4741ab…`, 1 Python files, 0 skipped
- Started 2026-12-14T18:04:35+00:00, elapsed 26.6s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 9 raw results, 23.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | unsafe_deserialization | low | `app.py:3` | B403 blacklist | bandit B403 | valid |
| not_investigated | debug_mode | high | `app.py:8` | avoid_hardcoded_config_SECRET_KEY | semgrep python.flask.security.audit.avoid_hardcoded_config_SECRET_KEY | valid |
| not_investigated | hardcoded_secret | low | `app.py:8` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | unsafe_deserialization | medium | `app.py:13` | avoid pickle | semgrep python.lang.security.deserialization.avoid-pickle | valid |
| not_investigated | other | medium | `app.py:27` | secure set cookie | semgrep python.flask.security.audit.secure-set-cookie | valid |
| not_investigated | unsafe_deserialization | medium | `app.py:31` | B301 blacklist | bandit B301 | valid |
| not_investigated | other | medium | `app.py:55` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | other | medium | `app.py:57` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | debug_mode | high | `app.py:59` | B201 flask_debug_true | bandit B201 | valid |
| not_investigated | other | medium | `app.py:59` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:59` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
