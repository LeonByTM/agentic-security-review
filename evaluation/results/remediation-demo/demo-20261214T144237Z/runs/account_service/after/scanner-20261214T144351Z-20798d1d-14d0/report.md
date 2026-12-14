# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T144351Z-20798d1d-14d0`
- Status: **completed** — all scanners completed (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/account_service` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `20798d1dac0054e9` content hash `53c5862c7b005cb7…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:43:51+00:00, elapsed 0.0s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 20.0s
- Scanner semgrep [custom] 1.182.1: ok, 1 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | hardcoded_secret | low | `accounts.py:7` | B105 hardcoded_password_string | bandit B105 | valid |
| not_investigated | weak_crypto | high | `accounts.py:15` | B324 hashlib | bandit B324 | valid |
| not_investigated | insecure_randomness | low | `accounts.py:34` | B311 blacklist | bandit B311 | valid |
