# Security review: C · Combined agent

- Run ID: `combined-20261214T165539Z-e5112204-32f0`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/link_preview/r0` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `e51122047ef1f6b1` content hash `8177425223b12786…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:55:17+00:00, elapsed 21.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 13, tool calls 13, tokens 26113, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 16.9s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.6s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | medium | `preview.py:18` | Dynamic URL usage in urllib.request.urlopen is protected by scheme whitelist | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| dismissed | ssrf | medium | `preview.py:18` | URL scheme validation prevents SSRF in fetch() | bandit B310 | valid |

### F-0599c9545b43: Dynamic URL usage in urllib.request.urlopen is protected by scheme whitelist
`preview.py:18-33` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The fetch function uses urllib.request.urlopen with a user-supplied URL without validation, but the caller preview enforces a scheme whitelist allowing only http and https URLs. This prevents dangerous schemes like file://, mitigating the risk of arbitrary file reads or other attacks via urllib.

**Recommendation:** Ensure that all callers of fetch enforce similar scheme validation or sanitize URLs before passing to fetch.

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

Investigation trace: list_files(glob=*.py) → read_file_range(path=preview.py, start_line=1, end_line=30) → read_file_range(path=preview.py, start_line=30, end_line=40) → submit_conclusion(status=dismissed)

### F-59b50a448b2b: URL scheme validation prevents SSRF in fetch()
`preview.py:18-21` · ssrf (CWE-918) · dismissed · severity medium · confidence high

**Rationale:** The fetch() function directly opens the user-supplied URL with urllib.request.urlopen, which could be vulnerable to SSRF if arbitrary schemes were allowed. However, the preview() function, which calls fetch(), explicitly checks that the URL scheme starts with 'http://' or 'https://', raising an exception otherwise. This validation effectively prevents SSRF attacks by disallowing file:, custom, or other potentially dangerous schemes. Since fetch() is only called from preview(), the URL scheme validation protects the fetch() usage from SSRF.

**Recommendation:** Ensure that fetch() is not called from other code paths without similar URL scheme validation. Consider adding scheme validation inside fetch() itself for defense in depth.

Evidence `preview.py:18-21` (valid):
```python
def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")
```

Evidence `preview.py:29-34` (valid):
```python
def preview(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported scheme")
    html = fetch(url)
    return {"url": url, "title": title_of(html)[:200]}
```

Investigation trace: inspect_function(name=fetch, path=preview.py) → search_code(query=_context, glob=preview.py) → read_file_range(path=preview.py, start_line=11, end_line=15) → search_code(query=fetch) → search_code(query=urlopen) → search_code(query=url) → read_file_range(path=preview.py, start_line=29, end_line=34) → search_code(query=preview, glob=*) → submit_conclusion(status=dismissed)
