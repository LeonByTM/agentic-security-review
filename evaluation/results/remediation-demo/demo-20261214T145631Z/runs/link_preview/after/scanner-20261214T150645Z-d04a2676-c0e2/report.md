# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T150645Z-d04a2676-c0e2`
- Status: **completed** — all scanners completed
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-m3a7_q0g/link_preview` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `d04a2676b8ecc754` content hash `b019345dce75be39…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:06:19+00:00, elapsed 26.2s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 20.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `preview.py:22` | dynamic urllib use detected | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| not_investigated | ssrf | medium | `preview.py:22` | B310 blacklist | bandit B310 | valid |
