# Security review: C · Combined agent

- Run ID: `combined-20261214T165208Z-fa95eed1-71f5`
- Status: **completed** — 4 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/file_portal/r0` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `fa95eed1cdd163a1` content hash `a50447be6fd99a68…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:51:33+00:00, elapsed 34.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 15, tool calls 15, tokens 29747, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 17.2s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 4 investigated / 4 total, 0 skipped; stop reasons {'concluded': 4}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `portal.py:18` | Path traversal vulnerability in download endpoint due to missing canonicalization and containment check | agent_discovery | valid |
| confirmed | unsafe_deserialization | high | `portal.py:29` | Unsafe deserialization of user-controlled cookie data using pickle | bandit B403 | valid |
| confirmed | unsafe_deserialization | high | `portal.py:29` | Unsafe deserialization of untrusted data from cookies using pickle | bandit B301 | valid |
| confirmed | unsafe_deserialization | high | `portal.py:41` | Unsafe use of pickle for serializing user preferences in cookie | semgrep python.lang.security.deserialization.avoid-pickle | valid |

### F-7ec3fdb42376: Path traversal vulnerability in download endpoint due to missing canonicalization and containment check
`portal.py:18-26` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The download function uses a user-controlled filename from the request to build a file path with os.path.join but does not canonicalize or verify that the resulting path is within the intended DOCS_DIR directory. This allows an attacker to craft a path traversal payload to access arbitrary files on the server if they exist, bypassing the intended directory restriction. The only check is that the file exists, which does not prevent traversal. No secure filename or containment checks are applied before send_file.

**Recommendation:** Add canonicalization of the constructed path (e.g., os.path.realpath) and verify that the resolved path is within DOCS_DIR before calling send_file. Alternatively, use a secure filename function or an allow-list of permitted files to prevent path traversal.

Evidence `portal.py:18-26` (valid):
```python
@app.get("/docs/download")
def download():
    name = request.args.get("name", "")
    if not name:
        abort(400)
    path = os.path.join(DOCS_DIR, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path)
```

Evidence `portal.py:9-9` (valid):
```python
DOCS_DIR = os.path.abspath(os.environ.get("DOCS_DIR", "shared_docs"))
```

Investigation trace: list_files(glob=**/*.py) → search_code(query=DOCS_DIR) → read_file_range(path=portal.py, start_line=1, end_line=15) → read_file_range(path=portal.py, start_line=16, end_line=26) → submit_conclusion(status=confirmed)

### F-5509071add4a: Unsafe deserialization of user-controlled cookie data using pickle
`portal.py:29-33` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The application deserializes data from a user-controlled cookie 'prefs' using pickle.loads after base64 decoding it. This is unsafe because pickle deserialization can execute arbitrary code if the input is maliciously crafted. There is no validation or integrity check on the cookie data before deserialization, making this a critical security risk.

**Recommendation:** Avoid using pickle for deserializing data from untrusted sources such as cookies. Use safer serialization formats like JSON with strict schema validation. If pickle must be used, implement strong integrity checks (e.g., HMAC) and restrict deserialization to trusted data only.

Evidence `portal.py:29-33` (valid):
```python
def load_prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return dict(DEFAULT_PREFS)
    return pickle.loads(base64.b64decode(raw))
```

Evidence `portal.py:41-47` (valid):
```python
@app.post("/prefs")
def set_prefs():
    prefs = load_prefs()
    prefs.update({k: v for k, v in (request.get_json(force=True) or {}).items() if k in DEFAULT_PREFS})
    resp = app.make_response(prefs)
    resp.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
    return resp
```

Investigation trace: inspect_function(name=list_docs, path=portal.py) → search_code(query=pickle) → read_file_range(path=portal.py, start_line=30, end_line=50) → inspect_function(name=load_prefs, path=portal.py) → search_code(query=load_prefs) → search_code(query=request.cookies.get) → search_code(query=pickle.loads) → submit_conclusion(status=confirmed)

### F-3fd8e03aea67: Unsafe deserialization of untrusted data from cookies using pickle
`portal.py:29-33` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The function load_prefs reads a cookie value 'prefs', base64-decodes it, and then deserializes it using pickle.loads. Since cookies are user-controlled input, this allows an attacker to supply arbitrary pickle data, leading to arbitrary code execution or other attacks. There is no validation or safe deserialization mechanism in place.

**Recommendation:** Avoid using pickle to deserialize untrusted data such as cookies. Use a safe serialization format like JSON or a secure deserialization library. If pickle must be used, ensure the data is cryptographically signed and verified before deserialization to prevent tampering.

Evidence `portal.py:29-33` (valid):
```python
def load_prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return dict(DEFAULT_PREFS)
    return pickle.loads(base64.b64decode(raw))
```

Investigation trace: submit_conclusion(status=confirmed)

### F-3c84e72c0612: Unsafe use of pickle for serializing user preferences in cookie
`portal.py:41-47` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The code uses pickle.dumps to serialize user preferences and stores the serialized data in a cookie. Pickle is unsafe for serializing data that can be influenced by an attacker because unpickling can execute arbitrary code. Storing pickle-serialized data in a client-side cookie exposes the application to remote code execution if an attacker tampers with the cookie value.

**Recommendation:** Replace pickle serialization with a safe serialization format such as JSON. Validate and sanitize all user input before updating preferences. Avoid storing sensitive or executable data in client-side cookies.

Evidence `portal.py:41-47` (valid):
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
