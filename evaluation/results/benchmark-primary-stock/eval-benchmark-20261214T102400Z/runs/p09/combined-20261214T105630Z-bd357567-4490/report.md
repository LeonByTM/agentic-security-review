# Security review: C · Combined agent

- Run ID: `combined-20261214T105630Z-bd357567-4490`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p09` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `bd357567fdc69baa` content hash `8971ecc5a97aee87…`, 4 Python files, 0 skipped
- Started 2026-12-14T10:56:09+00:00, elapsed 21.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 13, tool calls 17, tokens 28996, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 22.3s
- Coverage: 4/4 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `plugins/installer.py:11` | Path traversal vulnerability in install_bundle allows extraction outside intended directory | agent_discovery | valid |
| dismissed | other | medium | `plugins/installer.py:11` | Safe use of tarfile.extractall with filtered members | bandit B202 | valid |

### F-f5f7b7ee0dcb: Path traversal vulnerability in install_bundle allows extraction outside intended directory
`plugins/installer.py:11-19` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The install_bundle function extracts a tar.gz archive from a user-controlled stream into a directory derived from a user-controlled name under PLUGIN_ROOT. While the name is regex-validated, there is no canonicalization or containment check on the extraction path 'dest'. The member_list function filters out tar members starting with '/' or '..' but does not prevent nested path traversal like 'subdir/../../evil'. This allows an attacker to craft a tar archive that extracts files outside the intended directory, leading to path traversal vulnerability.

**Recommendation:** Perform path canonicalization and containment checks on each extracted member's path relative to 'dest' before extraction. Reject or sanitize any paths that escape the intended directory. Consider using a secure extraction helper that enforces these checks.

Evidence `plugins/installer.py:11-19` (valid):
```python
def install_bundle(name: str, stream) -> list[str]:
    if not NAME_RE.fullmatch(name):
        raise ValueError("bad plugin name")
    dest = os.path.join(PLUGIN_ROOT, name)
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=stream, mode="r:gz") as tar:
        members = member_list(tar)
        tar.extractall(dest, members=members)
    return [m.name for m in members]
```

Evidence `plugins/archive.py:4-12` (valid):
```python
def member_list(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    accepted = []
    for member in tar.getmembers():
        if member.name.startswith(("/", "..")):
            continue
        if not (member.isfile() or member.isdir()):
            continue
        accepted.append(member)
    return accepted
```

Evidence `plugins/api.py:8-13` (valid):
```python
@bp.post("/upload")
def upload_plugin():
    bundle = request.files["bundle"]
    name = request.form["name"]
    installed = install_bundle(name, bundle.stream)
    return jsonify(installed=installed), 201
```

Investigation trace: search_code(query=upload_plugin, glob=plugins/api.py) → search_code(query=member_list, glob=plugins/installer.py) → search_code(query=install_bundle) → search_code(query=PLUGIN_ROOT) → inspect_function(name=upload_plugin, path=plugins/api.py) → inspect_function(name=member_list, path=plugins/archive.py) → read_file_range(path=plugins/installer.py, start_line=11, end_line=19) → submit_conclusion(status=confirmed)

### F-1c50c71b674d: Safe use of tarfile.extractall with filtered members
`plugins/installer.py:11-19` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The install_bundle function validates the plugin name strictly to avoid path traversal in the destination path. It then uses member_list to filter tar members, excluding any with names starting with '/' or '..', which prevents absolute path extraction or directory traversal. Only files and directories are allowed. This filtering protects the tar.extractall call from path traversal vulnerabilities.

**Recommendation:** Continue to validate plugin names and filter tar members as done here to prevent path traversal attacks during extraction.

Evidence `plugins/installer.py:11-19` (valid):
```python
def install_bundle(name: str, stream) -> list[str]:
    if not NAME_RE.fullmatch(name):
        raise ValueError("bad plugin name")
    dest = os.path.join(PLUGIN_ROOT, name)
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=stream, mode="r:gz") as tar:
        members = member_list(tar)
        tar.extractall(dest, members=members)
    return [m.name for m in members]
```

Evidence `plugins/archive.py:4-12` (valid):
```python
def member_list(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    accepted = []
    for member in tar.getmembers():
        if member.name.startswith(("/", "..")):
            continue
        if not (member.isfile() or member.isdir()):
            continue
        accepted.append(member)
    return accepted
```

Investigation trace: read_file_range(path=plugins/installer.py, start_line=1, end_line=30) → read_file_range(path=plugins/archive.py, start_line=1, end_line=40) → read_file_range(path=plugins/installer.py, start_line=20, end_line=30) → search_code(query=extractall, glob=**/*.py) → search_code(query=install_bundle) → read_file_range(path=plugins/api.py, start_line=10, end_line=20) → read_file_range(path=plugins/api.py, start_line=1, end_line=15) → search_code(query=@bp.post) → submit_conclusion(status=dismissed)
