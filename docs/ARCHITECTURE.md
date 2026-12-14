# Architecture

## Actual (implemented, 2026-12-13)

```
intake (snapshot.py) ──► scanners.py (Bandit, Semgrep stock + custom) ──► normalized + deduped findings
      │                                                                         │
      ├──► code_index.py (AST) ──► discovery.py (scanner-independent candidates)│
      │                                   │                                     │
      │                                   ▼                                     ▼
      │                         agent.investigate()  ◄── tools.py (read-only, bounded, redacted)
      │                                   │                ▲
      │                                   ▼                │ llm.py (OpenAICompatibleBackend | MockBackend)
      │                         evidence.py (quote validation) 
      ▼                                   ▼
pipeline.run_mode / run_comparison ──► RunResult (findings.py) ──► report.py / compare.py / evaluation.py
      ▲                                   ▲
   cli.py                         security_ui/controller.py ◄── security_ui/app.py (Streamlit)
                                  github/pr.py (PR metadata, review preview)
```

| Module | Responsibility |
|---|---|
| `config.py` | env-based settings, limits, **model gate** (mock / local free / remote requires `ALLOW_PAID_API`) |
| `snapshot.py` | read-only, content-addressed snapshot of a local folder or an approved GitHub repo/PR; hooks disabled; secrets/symlinks/large files excluded; records commit, dirty flag |
| `scanners.py` | Bandit/Semgrep subprocesses (argv, timeouts, credential-free env), raw output kept, category mapping, dedup, tool errors ≠ no findings |
| `findings.py` | Pydantic schemas: Finding, Evidence, ToolCallRecord, ScannerRun, Usage, Coverage, RunResult |
| `code_index.py` | AST index: functions, decorators/routes, calls, imports → local files |
| `tools.py` | model tools: list_files, read_file_range, search_code, find_symbol, find_references, inspect_function, inspect_imports, get_scanner_findings, submit_conclusion |
| `discovery.py` | candidates: routes/helpers retrieving by id (IDOR), filesystem sinks fed by params/request data with intra-function propagation (path traversal), `random.*` calls |
| `agent.py` | mode B fixed-context review; mode C per-candidate tool loop with stop conditions |
| `evidence.py` | quotes must exist at cited lines; confirmed without valid evidence → uncertain |
| `pipeline.py` | modes A/B/C, status (completed/partial/failed/blocked), coverage, usage; scanner output cached per snapshot so A and C share it |
| `compare.py` | cross-mode clustering (same category+path, overlapping lines ±3) |
| `evaluation.py` | instance-level scoring, metrics, repeats, CSV/JSON/Markdown |
| `github/pr.py` | PR files/head via REST (read-only); review payload **preview**; no publishing |

**Mode C flow:** scanners → candidates (scanner findings ∪ discovery, merged, prioritized: primary
categories first) → for each of the first `AGENT_MAX_CANDIDATES`: system prompt + candidate JSON +
untrusted source excerpt → model calls tools (≤ `AGENT_MAX_TOOL_CALLS_PER_CANDIDATE`) → `submit_conclusion`
→ schema validation → evidence validation. Stop reasons: concluded, tool/token budget, repeated tool failure,
LLM error, invalid/no conclusion. Unconcluded candidates are kept as `uncertain` ("not assessed").
Scanner findings beyond the budget stay visible as `not_investigated`.

## Planned
- PR changed-file scoping of investigation (SEC-013), publishing job (SEC-014/015).
- Semgrep MCP / GitHub MCP: not integrated; the direct CLI/REST interface is currently sufficient (D-004).
- Optional remediation verifier (Chapter 08) as a separate isolated component.
- Development orchestrator (Chapter 02) entirely separate from this runtime.
