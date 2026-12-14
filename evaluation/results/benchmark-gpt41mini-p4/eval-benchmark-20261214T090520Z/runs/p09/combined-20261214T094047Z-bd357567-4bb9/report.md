# Security review: C · Combined agent

- Run ID: `combined-20261214T094047Z-bd357567-4bb9`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p09` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `bd357567fdc69baa` content hash `8971ecc5a97aee87…`, 4 Python files, 0 skipped
- Started 2026-12-14T09:40:23+00:00, elapsed 23.9s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 14, tool calls 17, tokens 30689, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 16.4s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 4/4 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 1, 'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `plugins/installer.py:11` | Path traversal vulnerability in plugin bundle installation | agent_discovery | valid |
| dismissed | other | medium | `plugins/installer.py:11` | Safe use of tarfile.extractall with filtered members | bandit B202 | valid |

### F-f5f7b7ee0dcb: Path traversal vulnerability in plugin bundle installation
`plugins/installer.py:11-19` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The tar extraction in install_bundle uses a user-uploaded tar.gz stream and extracts files into a directory named after a user-controlled 'name'. The 'name' is regex-validated but this does not prevent path traversal inside the tar archive. The member_list function filters out members starting with '/' or '..' but does not canonicalize or check for path traversal sequences inside member names. This allows an attacker to craft a tar archive with paths like 'subdir/../../evil' that escape the intended extraction directory, leading to path traversal.

**Recommendation:** Implement canonicalization and containment checks on tar member paths before extraction. Use safe extraction methods that ensure files are extracted only within the intended directory, e.g., by checking resolved paths with os.path.realpath or pathlib.Path.resolve and confirming they are within the destination directory.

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

Investigation trace: search_code(query=upload_plugin, glob=plugins/api.py) → search_code(query=member_list, glob=plugins/installer.py) → search_code(query=install_bundle, glob=plugins/api.py) → read_file_range(path=plugins/api.py, start_line=1, end_line=20) → read_file_range(path=plugins/installer.py, start_line=1, end_line=20) → read_file_range(path=plugins/archive.py, start_line=1, end_line=20) → read_file_range(path=plugins/archive.py, start_line=21, end_line=40) → submit_conclusion(status=confirmed)

### F-1c50c71b674d: Safe use of tarfile.extractall with filtered members
`plugins/installer.py:11-19` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The install_bundle function validates the plugin name against a strict regex to prevent path traversal. It then uses member_list to filter tar members, excluding absolute paths and parent directory references, and only allowing files and directories. This filtered list is passed to tar.extractall, mitigating path traversal risks. The destination directory is fixed under PLUGIN_ROOT, further containing extraction.

**Recommendation:** Continue to validate plugin names and tar members as done. Consider additional checks for symlinks inside tar members if relevant.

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

Evidence `plugins/installer.py:6-10` (valid):
```python
PLUGIN_ROOT = "/opt/portal/plugins"
NAME_RE = re.compile(r"[a-z0-9_-]{1,40}")
```

Investigation trace: find_symbol(name=member_list) → search_code(query=extractall) → read_file_range(path=plugins/archive.py, start_line=1, end_line=20) → search_code(query=install_bundle, glob=**/*.py) → inspect_function(name=install_bundle, path=plugins/installer.py) → search_code(query=NAME_RE) → read_file_range(path=plugins/installer.py, start_line=6, end_line=10) → search_code(query=PLUGIN_ROOT) → submit_conclusion(status=dismissed)
