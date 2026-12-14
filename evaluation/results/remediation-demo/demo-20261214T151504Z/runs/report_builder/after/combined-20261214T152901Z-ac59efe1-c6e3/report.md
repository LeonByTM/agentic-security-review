# Security review: C · Combined agent

- Run ID: `combined-20261214T152901Z-ac59efe1-c6e3`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-uyenicrh/report_builder` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `ac59efe163b2570c` content hash `69560b17fa77cd35…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:28:55+00:00, elapsed 5.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 1794, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 20.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | code_execution | high | `reports.py:23` | Use of eval with user-controlled input in computed_total function | bandit B307 | valid |

### F-79c99f4c3f93: Use of eval with user-controlled input in computed_total function
`reports.py:23-25` · code_execution (CWE-95) · confirmed · severity high · confidence high

**Rationale:** The computed_total function directly uses Python's eval() on the formula argument, which is a string. If this formula string can be influenced by an attacker, it can lead to arbitrary code execution. The use of eval here is risky and the function does not apply any sanitization or safer evaluation methods such as ast.literal_eval. This is a classic code execution vulnerability.

**Recommendation:** Replace eval with a safer evaluation method such as ast.literal_eval if possible, or implement a custom parser for allowed expressions. Validate and sanitize the formula input strictly before evaluation.

Evidence `reports.py:23-25` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals."""
    return eval(formula, {}, dict(totals))
```

Investigation trace: submit_conclusion(status=confirmed)
