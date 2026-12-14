# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T145332Z-11bec836-0a5b`
- Status: **completed** — all scanners completed
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/notes_app` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `11bec836eb582654` content hash `ba494ba221189e61…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:53:07+00:00, elapsed 25.1s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 19.6s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.8s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `app.py:88` | B104 hardcoded_bind_all_interfaces | bandit B104 | valid |
| not_investigated | other | medium | `app.py:88` | avoid_app_run_with_bad_host | semgrep python.flask.security.audit.avoid_app_run_with_bad_host | valid |
