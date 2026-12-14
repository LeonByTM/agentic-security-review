# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T145047Z-e5112204-fda7`
- Status: **completed** — all scanners completed (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/link_preview` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `e51122047ef1f6b1` content hash `8177425223b12786…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:50:47+00:00, elapsed 0.0s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 19.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.9s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | other | medium | `preview.py:20` | dynamic urllib use detected | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| not_investigated | ssrf | medium | `preview.py:20` | B310 blacklist | bandit B310 | valid |
