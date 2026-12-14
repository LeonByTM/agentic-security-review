# Security review: C · Combined agent

- Run ID: `combined-20261214T094113Z-bd357567-07df`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p09` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `bd357567fdc69baa` content hash `8971ecc5a97aee87…`, 4 Python files, 0 skipped
- Started 2026-12-14T09:40:47+00:00, elapsed 25.7s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 14, tool calls 16, tokens 31438, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 16.4s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 4/4 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | path_traversal | medium | `plugins/installer.py:11` | Safe extraction of tarfile with member path validation and plugin name validation | agent_discovery | valid |
| dismissed | other | medium | `plugins/installer.py:11` | Safe use of tarfile.extractall with validated members list | bandit B202 | valid |

### F-f5f7b7ee0dcb: Safe extraction of tarfile with member path validation and plugin name validation
`plugins/installer.py:11-19` · path_traversal (CWE-22) · dismissed · severity medium · confidence high

**Rationale:** The plugin name is validated against a regex before being used as a directory name, preventing directory traversal via the name. The tarfile members are filtered to exclude any with names starting with '/' or '..', preventing absolute or parent directory traversal during extraction. Thus, the extraction is confined to the intended directory under PLUGIN_ROOT.

**Recommendation:** Ensure NAME_RE is strict enough to allow only safe directory names. Consider using tarfile.extractall's optional path validation or safer extraction libraries if available.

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

Investigation trace: search_code(query=upload_plugin, glob=**/*.py) → search_code(query=member_list, glob=**/*.py) → search_code(query=tar.extractall, glob=**/*.py) → inspect_function(name=upload_plugin, path=plugins/api.py) → inspect_function(name=member_list, path=plugins/archive.py) → read_file_range(path=plugins/installer.py, start_line=10, end_line=20) → read_file_range(path=plugins/api.py, start_line=1, end_line=15)

### F-1c50c71b674d: Safe use of tarfile.extractall with validated members list
`plugins/installer.py:11-19` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The install_bundle function validates the plugin name against a strict regex to prevent directory traversal via the destination path. It then calls member_list to filter tar members, excluding any with names starting with '/' or '..', and only allowing files or directories. This filtered list is passed to tar.extractall, preventing path traversal attacks. Thus, the tar extraction is protected against malicious archive contents.

**Recommendation:** Continue to validate and filter tar members before extraction to prevent path traversal vulnerabilities.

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

Investigation trace: read_file_range(path=plugins/installer.py, start_line=1, end_line=30) → read_file_range(path=plugins/archive.py, start_line=1, end_line=40) → read_file_range(path=plugins/installer.py, start_line=20, end_line=30) → search_code(query=extractall, glob=**/*.py) → search_code(query=install_bundle) → read_file_range(path=plugins/api.py, start_line=10, end_line=20) → read_file_range(path=plugins/api.py, start_line=1, end_line=15) → search_code(query=@bp.post, glob=plugins/api.py) → submit_conclusion(status=dismissed)
