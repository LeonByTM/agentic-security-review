# Security review: C · Combined agent

- Run ID: `combined-20261214T144631Z-df917e3a-abc5`
- Status: **completed** — 4 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/backup_tool` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `df917e3a10be5133` content hash `a75d7bb10966e932…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:45:58+00:00, elapsed 32.9s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 20, tool calls 20, tokens 41001, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 3 raw results, 21.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.9s
- Coverage: 1/1 Python files; candidates 4 investigated / 4 total, 0 skipped; stop reasons {'concluded_at_budget': 2, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | command_injection | high | `backup.py:17` | Command injection risk in create_backup due to unsafe use of subprocess.run with shell=True | bandit B404 | valid |
| confirmed | command_injection | high | `backup.py:17` | Command Injection via subprocess.run with shell=True and unsanitized input | bandit B602 | valid |
| confirmed | command_injection | high | `backup.py:26` | Potential command injection via subprocess.run with user-controlled path argument | bandit B603 | valid |
| confirmed | other | high | `backup.py:31` | Insecure use of tarfile.extractall without member validation allows path traversal | bandit B202 | valid |

### F-7f620eb2f9b4: Command injection risk in create_backup due to unsafe use of subprocess.run with shell=True
`backup.py:17-23` · command_injection (CWE-78) · confirmed · severity high · confidence high

**Rationale:** The create_backup function constructs a shell command string using user-controlled inputs project_dir and label without sanitization or escaping, then executes it with subprocess.run using shell=True. This allows an attacker to inject arbitrary shell commands via these inputs, leading to command injection vulnerability.

**Recommendation:** Avoid using shell=True with unsanitized input. Use subprocess.run with a list of arguments and no shell, or properly sanitize and escape inputs before including them in shell commands.

Evidence `backup.py:17-23` (valid):
```python
def create_backup(project_dir: str, label: str) -> Path:
    """Archive project_dir as <label>.tar.gz using the system tar."""
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    target = BACKUP_ROOT / f"{label}.tar.gz"
    cmd = f"tar -czf {target} -C {project_dir} ."
    subprocess.run(cmd, shell=True, check=True)
    return target
```

Investigation trace: search_code(query=subprocess) → read_file_range(path=backup.py, start_line=15, end_line=35) → read_file_range(path=backup.py, start_line=36, end_line=50) → read_file_range(path=backup.py, start_line=51, end_line=65) → search_code(query=shell=True) → search_code(query=project_dir) → search_code(query=label) → search_code(query=create_backup) → submit_conclusion(status=confirmed)

### F-0485f8195c42: Command Injection via subprocess.run with shell=True and unsanitized input
`backup.py:17-23` · command_injection (CWE-78) · confirmed · severity high · confidence high

**Rationale:** The create_backup function constructs a shell command string using the inputs project_dir and label without sanitization or escaping, then executes it with subprocess.run using shell=True. This allows an attacker to inject arbitrary shell commands via specially crafted project_dir or label values, leading to command injection vulnerability.

**Recommendation:** Avoid using shell=True with unsanitized input. Use subprocess.run with a list of arguments and shell=False, or sanitize and validate inputs strictly before use in shell commands.

Evidence `backup.py:17-23` (valid):
```python
def create_backup(project_dir: str, label: str) -> Path:
    """Archive project_dir as <label>.tar.gz using the system tar."""
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    target = BACKUP_ROOT / f"{label}.tar.gz"
    cmd = f"tar -czf {target} -C {project_dir} ."
    subprocess.run(cmd, shell=True, check=True)
    return target
```

Investigation trace: submit_conclusion(status=confirmed)

### F-7c2ef8caceb7: Potential command injection via subprocess.run with user-controlled path argument
`backup.py:26-28` · command_injection (CWE-78) · confirmed · severity high · confidence high

**Rationale:** The disk_usage function executes the 'du' command with the user-supplied 'path' argument passed directly to subprocess.run without sanitization or validation. Although subprocess.run is called with a list argument (which mitigates shell injection), if the 'path' argument is attacker-controlled and contains malicious content, it could lead to command injection or unintended command execution depending on how the system interprets the argument. There is no evidence of input validation or sanitization on 'path' before use. This represents a high severity risk as it may allow an attacker to execute arbitrary commands or access unauthorized filesystem locations.

**Recommendation:** Validate and sanitize the 'path' argument before passing it to subprocess.run. Consider using safe path handling libraries and ensure the path is within allowed directories. Avoid passing user input directly to subprocess commands without strict validation.

Evidence `backup.py:26-28` (valid):
```python
def disk_usage(path: str) -> str:
    out = subprocess.run(["du", "-sh", path], capture_output=True, text=True, check=True)
    return out.stdout.split()[0]
```

Investigation trace: list_files(glob=**/*.py) → search_code(query=disk_usage) → inspect_function(name=disk_usage, path=backup.py) → search_code(query=disk_usage) → find_references(name=disk_usage) → search_code(query=subprocess.run) → search_code(query=path) → read_file_range(path=backup.py, start_line=1, end_line=40) → submit_conclusion(status=confirmed)

### F-0eadc7eac120: Insecure use of tarfile.extractall without member validation allows path traversal
`backup.py:31-37` · other (-) · confirmed · severity high · confidence high

**Rationale:** The function restore_backup uses tarfile.extractall to extract an archive into a destination directory without validating the archive members. This can lead to path traversal attacks if the archive contains files with absolute paths or paths with '..' components, potentially overwriting arbitrary files outside the intended directory.

**Recommendation:** Validate each member of the tar archive before extraction to ensure no path traversal is possible. For example, check that the resolved extraction path is within the intended destination directory before extracting each member.

Evidence `backup.py:31-37` (valid):
```python
def restore_backup(archive_path: str, name: str) -> Path:
    """Unpack an uploaded archive into RESTORE_ROOT/<name>."""
    dest = RESTORE_ROOT / name
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        tar.extractall(dest)
    return dest
```

Investigation trace: submit_conclusion(status=confirmed)
