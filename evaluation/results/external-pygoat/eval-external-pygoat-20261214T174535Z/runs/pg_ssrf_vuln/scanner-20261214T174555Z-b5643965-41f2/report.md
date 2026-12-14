# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T174555Z-b5643965-41f2`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_ssrf_vuln` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b5643965e8e95d5a` content hash `4cdea6ebec7a3600…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:45:35+00:00, elapsed 20.1s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 6 raw results, 17.7s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | hardcoded_secret | low | `app.py:5` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | other | medium | `app.py:17` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | ssrf | high | `app.py:28` | ssrf injection requests | semgrep python.django.security.injection.ssrf.ssrf-injection-requests | valid |
| not_investigated | other | medium | `app.py:30` | B113 request_without_timeout | bandit B113 | valid |
| not_investigated | other | medium | `app.py:30` | use raise for status | semgrep python.requests.best-practice.use-raise-for-status | valid |
| not_investigated | other | medium | `app.py:30` | use timeout | semgrep python.requests.best-practice.use-timeout | valid |
| not_investigated | other | medium | `app.py:53` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:53` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
