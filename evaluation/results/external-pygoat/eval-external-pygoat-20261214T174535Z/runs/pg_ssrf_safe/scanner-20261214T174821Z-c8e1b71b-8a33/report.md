# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T174821Z-c8e1b71b-8a33`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/external_pygoat/cases/pg_ssrf_safe` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `c8e1b71b671f1503` content hash `184655e1280429c1…`, 1 Python files, 0 skipped
- Started 2026-12-14T17:48:01+00:00, elapsed 20.4s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 5 raw results, 18.0s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | hardcoded_secret | low | `app.py:8` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | other | medium | `app.py:22` | unspecified open encoding | semgrep python.lang.best-practice.unspecified-open-encoding | valid |
| not_investigated | ssrf | high | `app.py:33` | ssrf injection requests | semgrep python.django.security.injection.ssrf.ssrf-injection-requests | valid |
| not_investigated | other | medium | `app.py:38` | use raise for status | semgrep python.requests.best-practice.use-raise-for-status | valid |
| not_investigated | other | medium | `app.py:61` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:61` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
