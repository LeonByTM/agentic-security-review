# Security review: C · Combined agent

- Run ID: `combined-20261214T094023Z-bd357567-6640`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p09` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `bd357567fdc69baa` content hash `8971ecc5a97aee87…`, 4 Python files, 0 skipped
- Started 2026-12-14T09:40:00+00:00, elapsed 23.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 11, tool calls 13, tokens 23937, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 16.4s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 4/4 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `plugins/installer.py:11` | Path traversal vulnerability in install_bundle via tarfile.extractall without path sanitization | agent_discovery | valid |
| dismissed | other | medium | `plugins/installer.py:11` | Safe use of tarfile.extractall with filtered members | bandit B202 | valid |

### F-f5f7b7ee0dcb: Path traversal vulnerability in install_bundle via tarfile.extractall without path sanitization
`plugins/installer.py:11-19` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The install_bundle function extracts a tar archive from a user-uploaded stream into a directory under PLUGIN_ROOT named by a user-controlled 'name'. Although member_list filters out members starting with '/' or '..', it does not prevent path traversal via nested paths like 'subdir/../../file'. There is no canonicalization or containment check on extracted paths. This allows an attacker to craft a tar archive that escapes the intended directory and writes files arbitrarily on the filesystem, a classic path traversal vulnerability.

**Recommendation:** Implement strict path sanitization on tar members before extraction, including canonicalization (e.g., using os.path.realpath) and containment checks to ensure extracted paths remain within the intended directory. Consider using a secure extraction helper that rejects or rewrites unsafe paths. Also, validate and sanitize the 'name' parameter more strictly if needed.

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

Investigation trace: search_code(query=upload_plugin) → search_code(query=member_list) → search_code(query=install_bundle) → read_file_range(path=plugins/api.py, start_line=1, end_line=20) → read_file_range(path=plugins/archive.py, start_line=1, end_line=15) → search_code(query=extractall, glob=plugins/installer.py) → search_code(query=extractall) → search_code(query=PLUGIN_ROOT) → submit_conclusion(status=confirmed)

### F-1c50c71b674d: Safe use of tarfile.extractall with filtered members
`plugins/installer.py:11-19` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The install_bundle function uses tarfile.extractall with a members list filtered by member_list. The member_list function explicitly excludes members whose names start with '/' or '..', which prevents absolute path extraction and directory traversal attacks. It also restricts extraction to files and directories only. This filtering mitigates the path traversal vulnerability typically associated with tarfile.extractall.

**Recommendation:** Continue to ensure member_list properly filters out unsafe paths and consider adding unit tests to verify this behavior.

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

Investigation trace: read_file_range(path=plugins/installer.py, start_line=1, end_line=30) → find_symbol(name=member_list) → read_file_range(path=plugins/archive.py, start_line=1, end_line=20) → read_file_range(path=plugins/installer.py, start_line=10, end_line=20)
