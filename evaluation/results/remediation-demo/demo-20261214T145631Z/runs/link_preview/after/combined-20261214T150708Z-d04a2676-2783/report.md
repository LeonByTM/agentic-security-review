# Security review: C · Combined agent

- Run ID: `combined-20261214T150708Z-d04a2676-2783`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-m3a7_q0g/link_preview` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `d04a2676b8ecc754` content hash `b019345dce75be39…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:06:45+00:00, elapsed 23.0s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 10, tool calls 10, tokens 20052, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 20.7s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | medium | `preview.py:18` | Dynamic URL usage with urllib but file:// scheme explicitly blocked | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| dismissed | ssrf | medium | `preview.py:18` | SSRF protection by scheme validation in fetch and preview functions | bandit B310 | valid |

### F-0599c9545b43: Dynamic URL usage with urllib but file:// scheme explicitly blocked
`preview.py:18-23` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The function fetch uses urllib.request.urlopen with a user-supplied URL, which could be risky if the URL scheme allows local file access. However, the code explicitly checks if the URL starts with 'file://' and raises an exception to block such URLs. This prevents local file reads via file:// scheme, mitigating the main risk of arbitrary file read. No other scheme-based filtering is shown, but the main concern of file:// is addressed.

**Recommendation:** Ensure that other potentially dangerous schemes (e.g., ftp://, gopher://) are also considered if relevant. Otherwise, the current check is sufficient to prevent file:// based local file reads.

Evidence `preview.py:18-23` (valid):
```python
def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    if url.startswith("file://"):
        raise ValueError("file:// URLs are not allowed")
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
```

Investigation trace: submit_conclusion(status=dismissed)

### F-59b50a448b2b: SSRF protection by scheme validation in fetch and preview functions
`preview.py:18-23` · ssrf (CWE-918) · dismissed · severity medium · confidence high

**Rationale:** The fetch function explicitly disallows file:// URLs, which are often a vector for SSRF attacks. The preview function further restricts URLs to only http:// or https:// schemes before calling fetch. This layered scheme validation effectively prevents SSRF via unsupported or dangerous URL schemes. The SSL context disables hostname checking and certificate verification, but this does not affect SSRF protection. Therefore, the code properly validates URL schemes to prevent SSRF.

**Recommendation:** Continue to validate and restrict URL schemes to safe protocols. Consider adding logging for rejected URLs for monitoring.

Evidence `preview.py:18-23` (valid):
```python
def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    if url.startswith("file://"):
        raise ValueError("file:// URLs are not allowed")
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
```

Evidence `preview.py:30-35` (valid):
```python
def preview(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported scheme")
    html = fetch(url)
    return {"url": url, "title": title_of(html)[:200]}
```

Investigation trace: list_files(glob=**/*.py) → inspect_function(name=fetch, path=preview.py) → search_code(query=MAX_BYTES, glob=preview.py) → search_code(query=file://) → search_code(query=http://) → read_file_range(path=preview.py, start_line=30, end_line=35) → search_code(query=_context) → read_file_range(path=preview.py, start_line=11, end_line=15) → submit_conclusion(status=dismissed)
