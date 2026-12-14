# Security review: C · Combined agent

- Run ID: `combined-20261214T165928Z-ac59efe1-a2ff`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/report_builder/r1` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `ac59efe163b2570c` content hash `69560b17fa77cd35…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:59:23+00:00, elapsed 5.2s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 1824, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.2s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | code_execution | high | `reports.py:23` | Use of insecure eval() for formula evaluation in computed_total function | bandit B307 | valid |

### F-79c99f4c3f93: Use of insecure eval() for formula evaluation in computed_total function
`reports.py:23-25` · code_execution (CWE-95) · confirmed · severity high · confidence high

**Rationale:** The computed_total function evaluates a formula string using Python's eval() with an empty globals and a dict of totals as locals. Although globals is empty, eval() still executes arbitrary Python expressions, which can lead to code execution vulnerabilities if the formula input is attacker-controlled or not strictly validated. The use of eval() here is flagged by Bandit and is a known security risk.

**Impact:** An attacker controlling the formula input could execute arbitrary Python code on the server, potentially leading to data leakage, modification, or system compromise.

**Recommendation:** Replace eval() with a safer alternative such as ast.literal_eval if the formula is limited to literals, or implement a custom parser for arithmetic expressions to avoid arbitrary code execution risks.

Evidence `reports.py:23-25` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals."""
    return eval(formula, {}, dict(totals))
```

Investigation trace: submit_conclusion(status=confirmed)
