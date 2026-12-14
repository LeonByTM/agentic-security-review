# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T180256Z-20687736-6bc4`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_crypto_safe` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `20687736cfa37d8a` content hash `4b161d516b5b90e6…`, 1 Python files, 0 skipped
- Started 2026-12-14T18:02:35+00:00, elapsed 21.4s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 19.0s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | hardcoded_secret | low | `app.py:11` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | hardcoded_secret | low | `app.py:67` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | other | medium | `app.py:72` | secure set cookie | semgrep python.flask.security.audit.secure-set-cookie | valid |
| not_investigated | other | medium | `app.py:83` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:83` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
