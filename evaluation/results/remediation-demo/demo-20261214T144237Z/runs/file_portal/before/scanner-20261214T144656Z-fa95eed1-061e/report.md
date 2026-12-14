# Security review: A · Traditional (Bandit + Semgrep)

- Run ID: `scanner-20261214T144656Z-fa95eed1-061e`
- Status: **completed** — all scanners completed
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/file_portal` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `fa95eed1cdd163a1` content hash `a50447be6fd99a68…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:46:31+00:00, elapsed 24.8s
- Usage: LLM calls 0, tool calls 0, tokens unknown, cost 0.0 (zero_local)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.7s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 18.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| not_investigated | unsafe_deserialization | low | `portal.py:4` | B403 blacklist | bandit B403 | valid |
| not_investigated | unsafe_deserialization | medium | `portal.py:33` | B301 blacklist | bandit B301 | valid |
| not_investigated | unsafe_deserialization | medium | `portal.py:46` | avoid pickle | semgrep python.lang.security.deserialization.avoid-pickle | valid |
