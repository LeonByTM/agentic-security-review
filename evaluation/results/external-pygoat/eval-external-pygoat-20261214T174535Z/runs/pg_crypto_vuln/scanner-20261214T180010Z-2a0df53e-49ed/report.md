# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T180010Z-2a0df53e-49ed`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_crypto_vuln` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `2a0df53ee7add4d8` content hash `d1f0bf460a83168a…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:59:37+00:00, elapsed 33.5s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.6s
- Scanner semgrep [stock] 1.182.1: ok, 5 raw results, 30.1s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | hardcoded_secret | low | `app.py:6` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | weak_crypto | high | `app.py:11` | B324 hashlib | bandit B324 | valid |
| not_investigated | weak_crypto | high | `app.py:22` | B324 hashlib | bandit B324 | valid |
| not_investigated | hardcoded_secret | low | `app.py:64` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | other | medium | `app.py:69` | secure set cookie | semgrep python.flask.security.audit.secure-set-cookie | valid |
| not_investigated | other | medium | `app.py:80` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:80` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
