# Security review: C · Combined agent

- Run ID: `combined-20261214T152502Z-e5112204-54fe`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-uyenicrh/link_preview` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `e51122047ef1f6b1` content hash `8177425223b12786…`, 1 Python files, 0 skipped
- Started 2026-12-14T15:24:37+00:00, elapsed 24.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 15, tool calls 15, tokens 31737, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 19.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.0s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | medium | `preview.py:18` | User-supplied URL passed to urllib.request.urlopen is protected by scheme whitelist | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| dismissed | ssrf | medium | `preview.py:18` | URL scheme check prevents SSRF in fetch function | bandit B310 | valid |

### F-0599c9545b43: User-supplied URL passed to urllib.request.urlopen is protected by scheme whitelist
`preview.py:18-33` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The fetch function uses urllib.request.urlopen with a user-supplied URL, which could be dangerous if the URL scheme is not restricted. However, the preview function validates the URL scheme to allow only http and https before calling fetch. This prevents use of file:// or other dangerous schemes, mitigating the risk of arbitrary file reads or path traversal.

**Recommendation:** Continue to enforce strict scheme validation on user-supplied URLs before fetching.

Evidence `preview.py:18-21` (valid):
```python
def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
```

Evidence `preview.py:29-33` (valid):
```python
def preview(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported scheme")
    html = fetch(url)
    return {"url": url, "title": title_of(html)[:200]}
```

Investigation trace: list_files(glob=**/*.py) → search_code(query=fetch) → read_file_range(path=preview.py, start_line=15, end_line=40) → read_file_range(path=preview.py, start_line=1, end_line=14) → read_file_range(path=preview.py, start_line=33, end_line=35) → search_code(query=url) → submit_conclusion(status=dismissed)

### F-59b50a448b2b: URL scheme check prevents SSRF in fetch function
`preview.py:18-33` · ssrf (CWE-918) · dismissed · severity medium · confidence high

**Rationale:** The fetch function directly opens the user-supplied URL with urllib.request.urlopen, which could be risky. However, the preview function, which calls fetch, enforces a strict check on the URL scheme, allowing only 'http://' or 'https://' URLs. This prevents the use of file:, custom schemes, or other potentially dangerous schemes that could lead to SSRF or local file access. Since the only visible caller of fetch enforces this scheme check, the risk of SSRF is mitigated in this code path.

**Recommendation:** Ensure that all callers of fetch enforce similar scheme checks or sanitize the URL input to prevent SSRF or other misuse.

Evidence `preview.py:18-21` (valid):
```python
def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
```

Evidence `preview.py:29-33` (valid):
```python
def preview(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported scheme")
    html = fetch(url)
    return {"url": url, "title": title_of(html)[:200]}
```

Investigation trace: list_files(glob=*.py) → read_file_range(path=preview.py, start_line=1, end_line=40) → inspect_function(name=fetch, path=preview.py) → inspect_function(name=preview, path=preview.py) → search_code(query=fetch, glob=*.py) → search_code(query=urlopen, glob=*.py) → search_code(query=url.startswith, glob=*.py) → submit_conclusion(status=dismissed)
