# Security review: C · Combined agent

- Run ID: `combined-20261214T105833Z-91db618a-cc64`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p10` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `91db618ad78e2457` content hash `9e38edda4008a1c1…`, 4 Python files, 0 skipped
- Started 2026-12-14T10:58:22+00:00, elapsed 11.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 6, tool calls 9, tokens 12922, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.8s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 46.2s
- Coverage: 4/4 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | path_traversal | medium | `intake/store.py:7` | Path traversal mitigated by filename cleaning before filesystem write | agent_discovery | valid |

### F-137927553533: Path traversal mitigated by filename cleaning before filesystem write
`intake/store.py:7-10` · path_traversal (CWE-22) · dismissed · severity medium · confidence high

**Rationale:** The user-supplied filename is sanitized by clean_upload_name before being used in save_incoming. This cleaning removes directory traversal characters and disallowed characters, and extracts only the basename. The save_incoming function then prefixes the sanitized name with a UUID and joins it with a fixed base directory INBOX. This prevents path traversal attacks because the filename cannot escape the INBOX directory.

**Recommendation:** Continue to ensure all filenames are sanitized with clean_upload_name or equivalent before saving. Consider adding unit tests to verify path traversal attempts are neutralized.

Evidence `intake/store.py:7-10` (valid):
```python
def save_incoming(name: str, data: bytes) -> str:
    target = INBOX / f"{uuid.uuid4().hex[:12]}-{name}"
    target.write_bytes(data)
    return target.name
```

Evidence `intake/naming.py:8-12` (valid):
```python
def clean_upload_name(raw: str) -> str:
    name = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    name = os.path.basename(name.replace("\\", "/"))
    name = _DISALLOWED.sub("_", name).strip("._")
    return name or "upload"
```

Evidence `intake/views.py:10-15` (valid):
```python
    upload = request.FILES.get("document")
    if upload is None:
        return HttpResponseBadRequest("missing document")
    name = clean_upload_name(upload.name)
    stored = save_incoming(name, upload.read())
    return JsonResponse({"stored_as": stored})
```

Investigation trace: search_code(query=INBOX) → search_code(query=save_incoming) → search_code(query=target) → search_code(query=write_bytes) → read_file_range(path=intake/store.py, start_line=1, end_line=15) → read_file_range(path=intake/views.py, start_line=10, end_line=20) → find_symbol(name=clean_upload_name) → read_file_range(path=intake/naming.py, start_line=8, end_line=18) → submit_conclusion(status=dismissed)

_Limitations: The investigation assumes that all calls to save_incoming use sanitized filenames as in intake/views.py. If save_incoming is called elsewhere with unsanitized names, path traversal risk may exist._
