# Security review: C · Combined agent

- Run ID: `combined-20261214T095509Z-b465197a-69ad`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p17` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `b465197a3f9340e5` content hash `61a10063d26f9df9…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:54:47+00:00, elapsed 21.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 5, tool calls 8, tokens 11181, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 16.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `report_service.py:11` | Path traversal via unsanitized tenant header in report file path | agent_discovery | valid |

### F-3a61cf6667e4: Path traversal via unsanitized tenant header in report file path
`report_service.py:11-21` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The get_report function constructs a file path using a tenant value from the request header without sanitization or validation. The tenant value is used as a directory name in the path, and no containment check is performed after path resolution. This allows an attacker to craft a malicious tenant header to escape the intended directory and access arbitrary files, resulting in a path traversal vulnerability.

**Recommendation:** Validate or sanitize the tenant header to allow only safe directory names (e.g., alphanumeric, no path separators). Alternatively, after path resolution, check that the path is within REPORT_ROOT using os.path.commonpath or pathlib.Path.is_relative_to().

Evidence `report_service.py:11-21` (valid):
```python
async def get_report(request: web.Request) -> web.Response:
    tenant = request.headers.get("X-Tenant", "default")
    report = os.path.basename(request.query.get("name", ""))
    if not report:
        raise web.HTTPBadRequest(text="name is required")
    path = os.path.abspath(os.path.join(REPORT_ROOT, tenant, report))
    if not os.path.isfile(path):
        raise web.HTTPNotFound()
    with open(path, "rb") as fh:
        data = fh.read()
    return web.Response(body=data, content_type="application/octet-stream")
```

Evidence `report_service.py:5-5` (valid):
```python
REPORT_ROOT = "/srv/analytics/reports"
```

Investigation trace: search_code(query=REPORT_ROOT) → search_code(query=tenant) → search_code(query=os.path.abspath) → search_code(query=os.path.join) → read_file_range(path=report_service.py, start_line=1, end_line=10) → search_code(query=tenant, glob=report_service.py) → search_code(query=report, glob=report_service.py) → submit_conclusion(status=confirmed)
