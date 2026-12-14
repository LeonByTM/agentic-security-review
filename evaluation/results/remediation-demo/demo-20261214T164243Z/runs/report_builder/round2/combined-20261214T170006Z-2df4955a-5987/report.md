# Security review: C · Combined agent

- Run ID: `combined-20261214T170006Z-2df4955a-5987`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/report_builder/r2` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `2df4955ae2773322` content hash `e31d17b1b5726122…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:59:58+00:00, elapsed 8.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 2170, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 16.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | code_execution | medium | `reports.py:23` | Safe evaluation of arithmetic formulas using AST parsing and validation | bandit B307 | valid |

### F-79c99f4c3f93: Safe evaluation of arithmetic formulas using AST parsing and validation
`reports.py:23-42` · code_execution (CWE-95) · dismissed · severity medium · confidence high

**Rationale:** The function computed_total parses the input formula string into an AST and strictly validates that only allowed node types are present, including arithmetic operations and variable names that must exist in the totals dictionary. This prevents arbitrary code execution. The eval is then run on a compiled AST with an empty globals dictionary and the totals dictionary as locals, limiting the evaluation context to safe arithmetic expressions only. This approach mitigates the risk of code injection or execution of unsafe code, making the use of eval here safe despite the scanner warning.

**Recommendation:** Continue using AST parsing and node validation to safely evaluate formulas. Avoid using raw eval on untrusted input without such checks.

Evidence `reports.py:23-42` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals safely."""
    # Only allow formulas with simple arithmetic operators and variable names from totals
    import ast

    allowed_nodes = {
        ast.Expression, ast.BinOp, ast.UnaryOp, ast.Num, ast.Load, ast.Name,
        ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.Pow, ast.USub, ast.UAdd, ast.Constant
    }

    tree = ast.parse(formula, mode='eval')

    for node in ast.walk(tree):
        if type(node) not in allowed_nodes:
            raise ValueError(f"Disallowed expression in formula: {type(node).__name__}")
        if isinstance(node, ast.Name) and node.id not in totals:
            raise ValueError(f"Unknown variable in formula: {node.id}")

    code = compile(tree, '<string>', 'eval')
    return eval(code, {}, totals)
```

Investigation trace: submit_conclusion(status=dismissed)
