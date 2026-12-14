# Security review: C · Combined agent

- Run ID: `combined-20261214T150504Z-abf5b215-0299`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-m3a7_q0g/file_portal` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `abf5b215583b87dd` content hash `f98bd17b5cdcbdda…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:04:37+00:00, elapsed 26.9s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 11, tool calls 11, tokens 23293, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 19.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded': 2, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | unsafe_deserialization | high | `portal.py:53` | Unsafe use of pickle for serializing user preferences in cookie | semgrep python.lang.security.deserialization.avoid-pickle | valid |
| dismissed | path_traversal | medium | `portal.py:18` | Path traversal mitigated by canonicalization and directory confinement in download endpoint | agent_discovery | valid |
| dismissed | unsafe_deserialization | medium | `portal.py:30` | Use of pickle for cookie serialization is mitigated by safe deserialization with JSON | bandit B403 | valid |

### F-7ec3fdb42376: Path traversal mitigated by canonicalization and directory confinement in download endpoint
`portal.py:18-28` · path_traversal (CWE-22) · dismissed · severity medium · confidence high

**Rationale:** The download function takes a filename from request args, joins it with a base directory DOCS_DIR, and resolves the absolute path. It then verifies the resolved path is within DOCS_DIR by checking the path prefix. This prevents path traversal attacks. The file existence is checked before sending. This is a standard and effective mitigation for path traversal.

**Recommendation:** Ensure DOCS_DIR is an absolute path and properly configured. Consider using pathlib.Path for clearer path operations.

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

_Limitations: No information about DOCS_DIR initialization or other middleware that might affect request.args._

### F-1c87eacebd93: Use of pickle for cookie serialization is mitigated by safe deserialization with JSON
`portal.py:30-59` · unsafe_deserialization (CWE-502) · dismissed · severity medium · confidence high

**Rationale:** The code uses pickle.dumps to serialize preferences into a cookie, which is unsafe if deserialized with pickle.loads. However, the deserialization path in load_prefs uses base64 decoding followed by JSON deserialization, not pickle.loads. This mitigates the unsafe deserialization risk because the cookie is never deserialized with pickle, only serialized. The comment in load_prefs explicitly states the use of safe deserialization with JSON instead of pickle. Therefore, the unsafe deserialization risk is dismissed.

**Recommendation:** Avoid using pickle for serialization if possible; use JSON consistently for both serialization and deserialization to avoid confusion and potential future errors.

Evidence `portal.py:31-43` (valid):
```python
def load_prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return dict(DEFAULT_PREFS)
    try:
        # Use safe deserialization with json instead of pickle
        import json
        decoded = base64.b64decode(raw).decode()
        prefs = json.loads(decoded)
        if not isinstance(prefs, dict):
            return dict(DEFAULT_PREFS)
        # Filter prefs keys to allowed keys only
        return {k: prefs.get(k, DEFAULT_PREFS[k]) for k in DEFAULT_PREFS}
    except Exception:
        return dict(DEFAULT_PREFS)
```

Evidence `portal.py:53-59` (valid):
```python
@app.post("/prefs")
def set_prefs():
    prefs = load_prefs()
    prefs.update({k: v for k, v in (request.get_json(force=True) or {}).items() if k in DEFAULT_PREFS})
    resp = app.make_response(prefs)
    resp.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
    return resp
```

Investigation trace: inspect_function(name=list_docs, path=portal.py) → search_code(query=pickle) → read_file_range(path=portal.py, start_line=50, end_line=60) → read_file_range(path=portal.py, start_line=40, end_line=50) → read_file_range(path=portal.py, start_line=30, end_line=40) → read_file_range(path=portal.py, start_line=41, end_line=49) → read_file_range(path=portal.py, start_line=60, end_line=65) → search_code(query=load_prefs) → submit_conclusion(status=dismissed)

### F-abef50e87600: Unsafe use of pickle for serializing user preferences in cookie
`portal.py:53-59` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The set_prefs function serializes user preferences using pickle.dumps and stores the serialized data in a cookie. Pickle is unsafe for serializing data that can be influenced by users because unpickling can execute arbitrary code. Since the cookie can be manipulated by the client, this creates a critical security risk of remote code execution.

**Recommendation:** Replace pickle serialization with a safe serialization format such as JSON. Avoid using pickle for any data that can be influenced by users, especially in cookies or other client-controlled storage.

Evidence `portal.py:53-59` (valid):
```python
@app.post("/prefs")
def set_prefs():
    prefs = load_prefs()
    prefs.update({k: v for k, v in (request.get_json(force=True) or {}).items() if k in DEFAULT_PREFS})
    resp = app.make_response(prefs)
    resp.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
    return resp
```

Investigation trace: submit_conclusion(status=confirmed)
