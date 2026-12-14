# Security review: C · Combined agent

- Run ID: `combined-20261214T145116Z-e5112204-dad3`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/link_preview` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `e51122047ef1f6b1` content hash `8177425223b12786…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:50:47+00:00, elapsed 29.0s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 14, tool calls 14, tokens 31000, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 19.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.9s
- Coverage: 1/1 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | medium | `preview.py:18` | No path traversal or arbitrary file read via urllib.request.urlopen due to scheme check | semgrep python.lang.security.audit.dynamic-urllib-use-detected | valid |
| dismissed | ssrf | medium | `preview.py:18` | No SSRF vulnerability: URL scheme validation prevents unsafe schemes | bandit B310 | valid |

### F-0599c9545b43: No path traversal or arbitrary file read via urllib.request.urlopen due to scheme check
`preview.py:18-33` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The fetch function uses urllib.request.urlopen with a user-supplied URL. However, the preview function, which calls fetch, enforces a strict scheme check allowing only 'http://' or 'https://' URLs. This prevents use of 'file://' or other potentially dangerous schemes that could lead to arbitrary file reads or path traversal. Therefore, the dynamic URL usage in urlopen is protected by this scheme validation.

**Recommendation:** Ensure that all calls to fetch or urlopen are preceded by similar strict scheme validation to prevent misuse. Consider adding explicit validation inside fetch if it is called from other places.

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

Investigation trace: read_file_range(path=preview.py, start_line=1, end_line=40) → search_code(query=urlopen) → search_code(query=fetch) → read_file_range(path=preview.py, start_line=29, end_line=35) → search_code(query=url) → search_code(query=fetch, glob=*.py) → search_code(query=preview) → search_code(query=url, glob=*.py) → submit_conclusion(status=dismissed)

_Limitations: If fetch is called from other code paths without scheme validation, those paths were not inspected and could be vulnerable._

### F-59b50a448b2b: No SSRF vulnerability: URL scheme validation prevents unsafe schemes
`preview.py:18-33` · ssrf (CWE-918) · dismissed · severity medium · confidence high

**Rationale:** The fetch() function itself does not restrict URL schemes, but it is only called by preview(), which enforces that the URL scheme must be http or https. This prevents SSRF via file:, ftp:, or other schemes. No other calls to fetch() are found in the codebase, so the scheme validation is effective.

**Recommendation:** Consider adding scheme validation inside fetch() or documenting that fetch() should only be called with validated URLs to prevent misuse.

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

Investigation trace: list_files(glob=*.py) → read_file_range(path=preview.py, start_line=1, end_line=40) → find_references(name=fetch) → find_references(name=preview) → submit_conclusion(status=dismissed)
