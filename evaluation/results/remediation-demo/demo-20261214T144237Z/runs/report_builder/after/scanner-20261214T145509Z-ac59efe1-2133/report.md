# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T145509Z-ac59efe1-2133`
- Status: **completed** — all scanners completed
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/report_builder` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `ac59efe163b2570c` content hash `69560b17fa77cd35…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:54:44+00:00, elapsed 25.5s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 20.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.9s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | code_execution | medium | `reports.py:25` | B307 blacklist | bandit B307 | valid |
