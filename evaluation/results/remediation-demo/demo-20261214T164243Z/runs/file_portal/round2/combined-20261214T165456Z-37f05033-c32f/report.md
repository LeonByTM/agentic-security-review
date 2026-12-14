# Security review: C · Combined agent

- Run ID: `combined-20261214T165456Z-37f05033-c32f`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/file_portal/r2` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `37f050339ea5717d` content hash `006cd01b57d2d9ff…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:54:39+00:00, elapsed 16.9s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 10, tool calls 10, tokens 19844, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 16.9s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | path_traversal | high | `portal.py:18` | Path traversal protection in download endpoint | agent_discovery | valid |
| dismissed | unsafe_deserialization | medium | `portal.py:31` | Safe deserialization of user preferences cookie without using pickle | bandit B403 | valid |

### F-7ec3fdb42376: Path traversal protection in download endpoint
`portal.py:18-28` · path_traversal (CWE-22) · dismissed · severity high · confidence high

**Rationale:** The download function takes a filename from the request, constructs an absolute path by joining it with a base directory DOCS_DIR, and then canonicalizes it with os.path.abspath. It then checks that the resulting path starts with DOCS_DIR plus a path separator, ensuring the file is within the allowed directory. If the check fails, it aborts with 403. This prevents path traversal attacks. It also checks that the file exists before sending it. Therefore, the path traversal risk is mitigated.

**Recommendation:** No changes needed; the current checks are sufficient to prevent path traversal.

Evidence `portal.py:18-28` (valid):
```python
@app.get("/docs/download")
def download():
    name = request.args.get("name", "")
    if not name:
        abort(400)
    path = os.path.abspath(os.path.join(DOCS_DIR, name))
    if not path.startswith(DOCS_DIR + os.sep):
        abort(403)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)
```

Investigation trace: submit_conclusion(status=dismissed)

### F-733ee3145b50: Safe deserialization of user preferences cookie without using pickle
`portal.py:31-44` · unsafe_deserialization (CWE-502) · dismissed · severity medium · confidence high

**Rationale:** The code imports pickle but does not use it for deserialization of user data. Instead, it safely deserializes user preferences from a cookie using base64 decoding followed by ast.literal_eval, which is safe against arbitrary code execution unlike pickle. There is no evidence of unsafe pickle usage in the code, so the candidate issue is a false positive.

**Recommendation:** Remove the unused pickle import if not needed to avoid confusion.

Evidence `portal.py:31-44` (valid):
```python
def load_prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return dict(DEFAULT_PREFS)
    try:
        # Use safe literal_eval on decoded string instead of pickle
        import ast
        decoded = base64.b64decode(raw).decode('utf-8')
        prefs = ast.literal_eval(decoded)
        if not isinstance(prefs, dict):
            return dict(DEFAULT_PREFS)
        return prefs
    except Exception:
        return dict(DEFAULT_PREFS)
```

Investigation trace: inspect_function(name=list_docs, path=portal.py) → inspect_function(name=send_file, path=portal.py) → search_code(query=pickle) → read_file_range(path=portal.py, start_line=30, end_line=40) → read_file_range(path=portal.py, start_line=40, end_line=50) → search_code(query=pickle.load) → search_code(query=pickle.loads) → search_code(query=pickle.dump) → submit_conclusion(status=dismissed)
