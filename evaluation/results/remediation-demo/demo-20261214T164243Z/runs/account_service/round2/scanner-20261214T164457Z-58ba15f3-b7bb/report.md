# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T164457Z-58ba15f3-b7bb`
- Status: **completed** — all scanners completed (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/account_service/r2` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `58ba15f33f0f454a` content hash `bfa35fdd17c272c8…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:44:57+00:00, elapsed 0.0s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 17.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.4s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | weak_crypto | high | `accounts.py:19` | B324 hashlib | bandit B324 | valid |
