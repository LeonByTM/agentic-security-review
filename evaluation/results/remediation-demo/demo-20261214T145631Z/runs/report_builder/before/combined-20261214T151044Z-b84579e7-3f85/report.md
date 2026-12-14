# Security review: C · Combined agent

- Run ID: `combined-20261214T151044Z-b84579e7-3f85`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/report_builder` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b84579e7e89df232` content hash `aa6ec6e6a39cd71a…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:10:24+00:00, elapsed 19.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 10, tool calls 10, tokens 20659, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 20.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.8s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | unsafe_deserialization | high | `reports.py:7` | Unsafe YAML deserialization using yaml.load with yaml.Loader | bandit B506 | valid |
| confirmed | code_execution | high | `reports.py:23` | Use of unsafe eval() on user-controlled formula in computed_total | bandit B307 | valid |

### F-5f973f10d7af: Unsafe YAML deserialization using yaml.load with yaml.Loader
`reports.py:7-11` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The function load_definition uses yaml.load with yaml.Loader which is known to be unsafe because it allows arbitrary code execution via deserialization of malicious YAML input. The recommended safe alternative is to use yaml.safe_load which restricts the YAML tags to simple Python objects and prevents arbitrary object instantiation.

**Recommendation:** Replace yaml.load(text, Loader=yaml.Loader) with yaml.safe_load(text) to safely parse YAML input without allowing arbitrary object instantiation.

Evidence `reports.py:7-11` (valid):
```python
7: def load_definition(text: str) -> dict:
8:     data = yaml.load(text, Loader=yaml.Loader)
9:     if not isinstance(data, dict) or "columns" not in data:
10:         raise ValueError("invalid report definition")
11:     return data
```

Investigation trace: submit_conclusion(status=confirmed)

### F-79c99f4c3f93: Use of unsafe eval() on user-controlled formula in computed_total
`reports.py:23-25` · code_execution (CWE-95) · confirmed · severity high · confidence high

**Rationale:** The computed_total function uses Python's eval() directly on the formula string, which is derived from the report definition YAML. There is no evidence of sanitization or use of a safer evaluation method such as ast.literal_eval. This allows arbitrary code execution if an attacker can control the formula string in the report definition.

**Recommendation:** Replace eval() with a safer evaluation method such as ast.literal_eval or a dedicated expression parser that only allows arithmetic operations. Validate and sanitize the formula input before evaluation to prevent code injection.

Evidence `reports.py:23-25` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals."""
    return eval(formula, {}, dict(totals))
```

Evidence `reports.py:28-33` (valid):
```python
def build(definition_text: str, rows: list[dict]) -> dict:
    d = load_definition(definition_text)
    totals = {c["name"]: aggregate(rows, c["name"], c.get("agg", "sum")) for c in d["columns"]}
    for name, formula in (d.get("formulas") or {}).items():
        totals[name] = computed_total(formula, totals)
    return {"title": d.get("title", "Report"), "totals": totals}
```

Investigation trace: inspect_function(name=computed_total, path=reports.py) → search_code(query=computed_total) → read_file_range(path=reports.py, start_line=20, end_line=40) → search_code(query=computed_total, glob=**/*.py) → search_code(query=eval) → search_code(query=formula) → read_file_range(path=reports.py, start_line=1, end_line=10) → read_file_range(path=reports.py, start_line=10, end_line=20) → submit_conclusion(status=confirmed)
