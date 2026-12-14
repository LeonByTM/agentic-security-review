# Security review: C · Combined agent

- Run ID: `combined-20261214T144733Z-fa95eed1-6001`
- Status: **completed** — 4 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/remediation_demo/cases/file_portal` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `fa95eed1cdd163a1` content hash `a50447be6fd99a68…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:46:56+00:00, elapsed 37.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 18, tool calls 18, tokens 37576, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 2 raw results, 0.7s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 18.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 4 investigated / 4 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 3}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `portal.py:18` | Path traversal vulnerability in download endpoint | agent_discovery | valid |
| confirmed | unsafe_deserialization | high | `portal.py:29` | Unsafe deserialization of client-controlled cookie data using pickle.loads | bandit B403 | valid |
| confirmed | other | high | `portal.py:29` | Unsafe deserialization of untrusted cookie data using pickle | bandit B301 | valid |
| confirmed | unsafe_deserialization | high | `portal.py:41` | Unsafe use of pickle for serializing user preferences in cookie | semgrep python.lang.security.deserialization.avoid-pickle | valid |

### F-7ec3fdb42376: Path traversal vulnerability in download endpoint
`portal.py:18-26` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The download function constructs a file path by joining a user-controlled 'name' parameter to a base directory DOCS_DIR. There is no canonicalization or containment check to ensure the resulting path is within DOCS_DIR. This allows an attacker to craft a 'name' parameter with path traversal sequences (e.g., '../') to access arbitrary files on the server filesystem, leading to a path traversal vulnerability.

**Recommendation:** Perform path canonicalization (e.g., os.path.realpath) on the constructed path and verify it is within DOCS_DIR before calling send_file. Alternatively, implement an allow-list of permitted filenames or use a secure file serving utility that prevents path traversal.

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

Investigation trace: search_code(query=DOCS_DIR) → read_file_range(path=portal.py, start_line=1, end_line=18) → inspect_function(name=download, path=portal.py) → search_code(query=send_file) → search_code(query=name) → search_code(query=DOCS_DIR) → search_code(query=os.path.join) → search_code(query=os.path.abspath) → submit_conclusion(status=confirmed)

### F-5509071add4a: Unsafe deserialization of client-controlled cookie data using pickle.loads
`portal.py:29-33` · unsafe_deserialization (CWE-502) · confirmed · severity high · confidence high

**Rationale:** The application deserializes user preferences from a client-controlled cookie using pickle.loads without any integrity or authenticity checks. This allows an attacker to craft malicious pickle data to execute arbitrary code on the server, a classic unsafe deserialization vulnerability.

**Recommendation:** Replace pickle serialization with a safer format such as JSON for client-stored data. If serialization is necessary, use cryptographic signing or encryption to ensure integrity and authenticity before deserialization.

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

Investigation trace: search_code(query=pickle) → read_file_range(path=portal.py, start_line=30, end_line=50) → read_file_range(path=portal.py, start_line=20, end_line=29) → inspect_function(name=load_prefs) → search_code(query=prefs) → read_file_range(path=portal.py, start_line=35, end_line=49) → submit_conclusion(status=confirmed)

### F-746f314bec82: Unsafe deserialization of untrusted cookie data using pickle
`portal.py:29-33` · other (-) · confirmed · severity high · confidence high

**Rationale:** The function load_prefs reads a cookie named 'prefs' and directly deserializes its base64-decoded value using pickle.loads. Since pickle is unsafe for deserializing untrusted data, this allows an attacker to craft a malicious cookie that can execute arbitrary code on the server.

**Recommendation:** Avoid using pickle for deserializing untrusted data such as cookies. Use safer serialization formats like JSON or implement strict validation and integrity checks on the cookie data before deserialization.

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

**Rationale:** The use of pickle.dumps to serialize user preferences and store them in a cookie is unsafe because pickle is vulnerable to arbitrary code execution when deserializing untrusted data. If the cookie is later read and unpickled, an attacker could manipulate the cookie value to execute arbitrary code on the server.

**Recommendation:** Replace pickle serialization with a safer alternative such as JSON serialization for storing user preferences in cookies. JSON is text-based and does not allow code execution during deserialization.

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

_Limitations: The analysis assumes that the cookie value is later deserialized using pickle.loads or similar without proper validation or sandboxing. The snapshot does not show the deserialization code._
