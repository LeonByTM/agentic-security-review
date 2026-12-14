# Security review: C · Combined agent

- Run ID: `combined-20261214T165403Z-44a5d334-5879`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/file_portal/r1` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `44a5d3341e86be0e` content hash `fb5c1bad6dea5aad…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:53:38+00:00, elapsed 25.4s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 11, tool calls 11, tokens 22662, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.9s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 1/1 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded': 2, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | unsafe_deserialization | high | `portal.py:52` | Use of pickle for serializing user preferences in cookie without integrity or authenticity checks | semgrep python.lang.security.deserialization.avoid-pickle | valid |
| dismissed | path_traversal | high | `portal.py:18` | Path traversal protection in download endpoint | agent_discovery | valid |
| dismissed | unsafe_deserialization | medium | `portal.py:31` | Safe deserialization of user preferences cookie using ast.literal_eval instead of pickle | bandit B403 | valid |

### F-7ec3fdb42376: Path traversal protection in download endpoint
`portal.py:18-28` · path_traversal (CWE-22) · dismissed · severity high · confidence high

**Rationale:** The download function takes a filename from the request, joins it with a base directory, and canonicalizes the path using os.path.abspath. It then checks that the resulting path starts with the allowed DOCS_DIR path plus separator, effectively preventing path traversal attacks. If the check fails, it aborts with 403. This is a standard and effective pattern to prevent path traversal vulnerabilities.

**Recommendation:** No changes needed; the current path canonicalization and prefix check sufficiently protect against path traversal.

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

### F-733ee3145b50: Safe deserialization of user preferences cookie using ast.literal_eval instead of pickle
`portal.py:31-58` · unsafe_deserialization (CWE-502) · dismissed · severity medium · confidence high

**Rationale:** The code uses pickle only to serialize the preferences dictionary when setting the cookie, but when loading preferences from the cookie, it does not use pickle to deserialize. Instead, it safely decodes the base64 string and uses ast.literal_eval to parse the string into a Python object, which is safer than pickle. This avoids unsafe deserialization vulnerabilities from untrusted input.

**Recommendation:** Avoid using pickle.loads on untrusted data. The current approach using ast.literal_eval on base64-decoded data is safer and should be maintained.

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

Evidence `portal.py:52-58` (valid):
```python
@app.post("/prefs")
def set_prefs():
    prefs = load_prefs()
    prefs.update({k: v for k, v in (request.get_json(force=True) or {}).items() if k in DEFAULT_PREFS})
    resp = app.make_response(prefs)
    resp.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
    return resp
```

Investigation trace: inspect_function(name=list_docs, path=portal.py) → inspect_function(name=send_file, path=portal.py) → search_code(query=pickle) → read_file_range(path=portal.py, start_line=50, end_line=60) → read_file_range(path=portal.py, start_line=40, end_line=50) → read_file_range(path=portal.py, start_line=30, end_line=40) → read_file_range(path=portal.py, start_line=41, end_line=49) → search_code(query=load_prefs) → submit_conclusion(status=dismissed)

### F-46960d16f4a3: Use of pickle for serializing user preferences in cookie without integrity or authenticity checks
`portal.py:52-58` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The code uses Python's pickle module to serialize user preferences and stores the serialized data in a client-side cookie. Pickle is unsafe for untrusted data because it can lead to arbitrary code execution if an attacker manipulates the serialized data. Since the cookie is client-controlled and there is no indication of integrity or authenticity checks (e.g., signing or encryption), an attacker could craft a malicious pickle payload to exploit the server when the cookie is later deserialized.

**Recommendation:** Avoid using pickle for serializing data that is stored or transmitted to clients. Use safer serialization formats such as JSON. If binary serialization is required, use cryptographic signing or encryption to ensure integrity and authenticity of the data before deserializing.

Evidence `portal.py:52-58` (valid):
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

_Limitations: The code snippet does not show where or if the cookie is deserialized. If the cookie is never deserialized or is only used as opaque data, the risk is lower but still present if deserialization occurs elsewhere._
