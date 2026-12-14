# Security review: C · Combined agent

- Run ID: `combined-20261214T165847Z-b84579e7-1d66`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/report_builder/r0` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b84579e7e89df232` content hash `aa6ec6e6a39cd71a…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:58:31+00:00, elapsed 16.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 10, tool calls 10, tokens 19743, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 16.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | unsafe_deserialization | high | `reports.py:7` | Unsafe use of yaml.load allowing arbitrary object instantiation | bandit B506 | valid |
| confirmed | code_execution | high | `reports.py:23` | Use of eval with user-controlled input in computed_total function | bandit B307 | valid |

### F-5f973f10d7af: Unsafe use of yaml.load allowing arbitrary object instantiation
`reports.py:7-11` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The function load_definition uses yaml.load with yaml.Loader, which is known to be unsafe because it can instantiate arbitrary Python objects from the YAML input. This can lead to code execution or other security issues if untrusted YAML input is processed. There is no indication of any protection or sanitization of the input before loading. The safer alternative yaml.safe_load is not used.

**Recommendation:** Replace yaml.load with yaml.safe_load to safely parse YAML input without allowing arbitrary object instantiation.

Evidence `reports.py:7-11` (valid):
```python
def load_definition(text: str) -> dict:
    data = yaml.load(text, Loader=yaml.Loader)
    if not isinstance(data, dict) or "columns" not in data:
        raise ValueError("invalid report definition")
    return data
```

Investigation trace: list_files(glob=**/*.py) → read_file_range(path=reports.py, start_line=1, end_line=15) → search_code(query=load_definition, glob=**/*.py) → find_references(name=load_definition) → read_file_range(path=reports.py, start_line=20, end_line=35) → search_code(query=load_definition, glob=**/*.py) → search_code(query=yaml.load) → search_code(query=yaml.safe_load) → submit_conclusion(status=confirmed)

### F-79c99f4c3f93: Use of eval with user-controlled input in computed_total function
`reports.py:23-25` · code_execution (CWE-95) · confirmed · severity high · confidence high

**Rationale:** The computed_total function directly uses Python's eval() on the formula string without any sanitization or restriction. This allows an attacker to execute arbitrary code if they can control the formula input. The use of eval here is flagged by Bandit (rule B307) as insecure. A safer alternative would be to use ast.literal_eval or a dedicated expression parser that does not allow code execution.

**Recommendation:** Replace eval with a safer evaluation method such as ast.literal_eval if the formulas are simple literals, or use a safe expression evaluation library like asteval or numexpr. Validate and sanitize the formula input to prevent code injection.

Evidence `reports.py:23-25` (valid):
```python
def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals."""
    return eval(formula, {}, dict(totals))
```

Investigation trace: submit_conclusion(status=confirmed)

_Limitations: The exact source of the formula input is not shown, so the level of user control is uncertain. However, the use of eval on any untrusted input is a critical risk._
