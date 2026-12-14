# Security review: C · Combined agent

- Run ID: `combined-20261214T164639Z-df917e3a-ccfd`
- Status: **completed** — 4 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/backup_tool/r0` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `df917e3a10be5133` content hash `a75d7bb10966e932…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:46:08+00:00, elapsed 31.4s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 18, tool calls 20, tokens 37180, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 5 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 3 raw results, 16.8s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 4 investigated / 4 total, 0 skipped; stop reasons {'concluded_at_budget': 2, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | command_injection | high | `backup.py:17` | Command injection via subprocess.run with shell=True and unsanitized input | bandit B404 | valid |
| confirmed | command_injection | high | `backup.py:17` | Command Injection via subprocess.run with shell=True and unsanitized input | bandit B602 | valid |
| confirmed | other | high | `backup.py:31` | Insecure use of tarfile.extractall without validation allows path traversal | bandit B202 | valid |
| uncertain | command_injection | high | `backup.py:26` | Potential command injection via subprocess.run with user-controlled path argument | bandit B603 | valid |

### F-7f620eb2f9b4: Command injection via subprocess.run with shell=True and unsanitized input
`backup.py:17-23` · command_injection (CWE-78) · confirmed · severity high · confidence high

**Rationale:** The create_backup function constructs a shell command string using user-controlled inputs project_dir and label without sanitization or escaping, then executes it with subprocess.run using shell=True. This allows an attacker to inject arbitrary shell commands via these inputs, leading to command injection vulnerability.

**Recommendation:** Avoid using shell=True with unsanitized input. Use a list of arguments with subprocess.run to avoid shell interpretation, or sanitize/validate inputs strictly before use in shell commands.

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

Investigation trace: search_code(query=subprocess) → read_file_range(path=backup.py, start_line=20, end_line=30) → read_file_range(path=backup.py, start_line=15, end_line=25) → search_code(query=create_backup) → find_references(name=create_backup) → search_code(query=label) → search_code(query=project_dir) → search_code(query=create_backup() → submit_conclusion(status=confirmed)

### F-0485f8195c42: Command Injection via subprocess.run with shell=True and unsanitized input
`backup.py:17-23` · command_injection (CWE-78) · confirmed · severity high · confidence high

**Rationale:** The create_backup function constructs a shell command string using user-controlled inputs project_dir and label without any sanitization or escaping. It then executes this command with subprocess.run using shell=True, which allows shell injection if either input contains malicious shell metacharacters. This is a classic command injection vulnerability.

**Recommendation:** Avoid using shell=True with unsanitized input. Use subprocess.run with a list of arguments and shell=False, or sanitize/escape inputs properly before including them in shell commands.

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
`backup.py:26-28` · command_injection (CWE-78) · uncertain · severity high · confidence medium

**Rationale:** The disk_usage function executes the 'du' command with a path argument passed directly from the function parameter. This parameter could be user-controlled. Although subprocess.run is called with a list argument (which mitigates shell injection), if the path argument contains malicious content or special characters, it could lead to unexpected behavior or command injection in some environments. There is no evidence of input validation or sanitization on the path parameter in the inspected code. No usage context or authorization checks were found to determine if the input is controlled or sanitized elsewhere. Without further context, the risk of command injection cannot be ruled out.

**Recommendation:** Validate and sanitize the path parameter before passing it to subprocess.run. Consider using safe libraries or APIs for disk usage information instead of shell commands. If subprocess.run must be used, ensure the input is strictly validated and sanitized to prevent injection.

Evidence `backup.py:26-28` (valid):
```python
def disk_usage(path: str) -> str:
    out = subprocess.run(["du", "-sh", path], capture_output=True, text=True, check=True)
    return out.stdout.split()[0]
```

Investigation trace: search_code(query=disk_usage) → search_code(query=subprocess.run) → search_code(query=path) → inspect_function(name=disk_usage, path=backup.py) → search_code(query=disk_usage, glob=**/*.py) → search_code(query=disk_usage() → search_code(query=path) → search_code(query=disk_usage, glob=**/*.py) → submit_conclusion(status=uncertain)

### F-0eadc7eac120: Insecure use of tarfile.extractall without validation allows path traversal
`backup.py:31-37` · other (-) · confirmed · severity high · confidence high

**Rationale:** The function restore_backup extracts a tar.gz archive to a destination directory derived from user input (name). It uses tarfile.extractall without any checks to prevent path traversal attacks via malicious archive members with absolute or relative paths that escape the intended extraction directory. This can lead to arbitrary file overwrite or creation outside the intended directory.

**Recommendation:** Validate and sanitize the members of the tar archive before extraction. Implement a safe extraction method that checks each member's path to ensure it is within the intended extraction directory, rejecting or sanitizing any paths that attempt to escape.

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

_Limitations: No additional context or usage patterns are available to determine if the input archive_path or name are sanitized elsewhere before calling this function._
