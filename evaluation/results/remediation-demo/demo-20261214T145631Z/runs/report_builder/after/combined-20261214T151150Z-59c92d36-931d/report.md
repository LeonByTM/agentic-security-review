# Security review: C · Combined agent

- Run ID: `combined-20261214T151150Z-59c92d36-931d`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-m3a7_q0g/report_builder` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `59c92d3653522bba` content hash `de3a579e55bf57bd…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:11:40+00:00, elapsed 9.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 2315, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 21.2s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.8s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | code_execution | high | `reports.py:25` | Unsafe use of eval in computed_total function | bandit B307 | valid |

### F-c4b634d4e919: Unsafe use of eval in computed_total function
`reports.py:25-46` · code_execution (CWE-95) · confirmed · severity high · confidence high

**Rationale:** The function computed_total parses a formula string into an AST and restricts node types and disallows function calls, then evaluates the compiled AST using eval with a restricted globals and locals dictionary. However, using eval even on compiled AST can be risky if the input formula is attacker-controlled, as subtle bypasses or future changes could lead to code execution vulnerabilities. The scanner flagged this as a use of possibly insecure function eval and recommended using safer alternatives like ast.literal_eval, which is safer but limited to literals. Since the formula involves variables and operators, a safer approach would be to use a dedicated expression evaluator library or a carefully implemented safe evaluator rather than eval.

**Recommendation:** Replace eval with a safer evaluation method, such as a dedicated expression evaluator library or a custom safe evaluator that does not use eval. Avoid using eval on user-controlled input even if AST checks are performed.

Evidence `reports.py:25-46` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals safely."""
    # Parse the formula into an AST
    node = ast.parse(formula, mode='eval')

    # Define allowed node types
    allowed_nodes = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Num, ast.Name, ast.Load, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.Pow, ast.USub, ast.UAdd, ast.Constant, ast.Call)

    for n in ast.walk(node):
        if not isinstance(n, allowed_nodes):
            raise ValueError(f"Disallowed expression in formula: {type(n).__name__}")
        # Disallow function calls
        if isinstance(n, ast.Call):
            raise ValueError("Function calls are not allowed in formula")

    # Only allow names that exist in totals
    for n in [n for n in ast.walk(node) if isinstance(n, ast.Name)]:
        if n.id not in totals:
            raise ValueError(f"Unknown variable in formula: {n.id}")

    # Evaluate the expression safely
    return eval(compile(node, '<string>', 'eval'), {}, dict(totals))
```

Investigation trace: submit_conclusion(status=confirmed)
