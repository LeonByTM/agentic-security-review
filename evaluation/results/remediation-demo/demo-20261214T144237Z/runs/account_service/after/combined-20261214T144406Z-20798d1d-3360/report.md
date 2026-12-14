# Security review: C · Combined agent

- Run ID: `combined-20261214T144406Z-20798d1d-3360`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-5f2so992/account_service` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `20798d1dac0054e9` content hash `53c5862c7b005cb7…`, 1 Python files, 0 skipped
- Started 2026-12-14T14:43:51+00:00, elapsed 15.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 9, tool calls 11, tokens 18961, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 20.0s
- Scanner semgrep [custom] 1.182.1: ok, 1 raw results, 2.7s
- Coverage: 1/1 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | hardcoded_secret | high | `accounts.py:7` | Hardcoded secret key in accounts.py | bandit B105 | valid |
| confirmed | weak_crypto | high | `accounts.py:14` | Use of weak MD5 hash for password hashing in hash_password function | bandit B324 | valid |
| confirmed | insecure_randomness | high | `accounts.py:31` | Use of insecure random for security-sensitive reset tokens | bandit B311 | valid |

### F-c058369ab7ba: Use of insecure random for security-sensitive reset tokens
`accounts.py:31-36` · insecure_randomness (CWE-330) · confirmed · severity high · confidence high

**Rationale:** The function new_reset_token generates a password reset token using random.choice from the standard random module, which is not suitable for security-sensitive tokens. The token is stored and used for password reset, making it security-sensitive. There is no indication of use of a cryptographically secure random generator. This is a confirmed insecure randomness vulnerability.

**Recommendation:** Use a cryptographically secure random generator such as secrets.choice or secrets.token_urlsafe for generating security-sensitive tokens.

Evidence `accounts.py:31-36` (valid):
```python
def new_reset_token(username: str) -> str:
    if username not in _users:
        raise KeyError(username)
    token = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(24))
    _reset_tokens[token] = (username, time.time() + RESET_TTL)
    return token
```

Investigation trace: search_code(query=_reset_tokens) → search_code(query=new_reset_token) → search_code(query=random.choice) → read_file_range(path=accounts.py, start_line=1, end_line=20) → read_file_range(path=accounts.py, start_line=30, end_line=45) → read_file_range(path=accounts.py, start_line=46, end_line=60) → search_code(query=random) → search_code(query=reset_password) → submit_conclusion(status=confirmed)

### F-e86cb5d7b345: Hardcoded secret key in accounts.py
`accounts.py:7-7` · hardcoded_secret (CWE-798) · confirmed · severity high · confidence high

**Rationale:** The file accounts.py contains a hardcoded secret key string assigned to SECRET_KEY. Hardcoded secrets in source code are a security risk because they can be exposed in version control, leaks, or unauthorized access, leading to compromise of the system relying on this key.

**Recommendation:** Remove the hardcoded secret from the source code. Use environment variables or secure secret management solutions to inject secrets at runtime.

Evidence `accounts.py:7-7` (valid):
```python
SECRET_KEY = "s3cr3t-signing-key-2026"
```

Investigation trace: submit_conclusion(status=confirmed)

### F-e75e3ea5b834: Use of weak MD5 hash for password hashing in hash_password function
`accounts.py:14-15` · weak_crypto (CWE-327) · confirmed · severity high · confidence high

**Rationale:** The hash_password function uses hashlib.md5 to hash passwords. MD5 is a cryptographically broken and unsuitable algorithm for password hashing due to its vulnerability to collision attacks and fast computation, which facilitates brute-force attacks. Secure password hashing should use algorithms designed for that purpose, such as bcrypt, Argon2, or PBKDF2.

**Recommendation:** Replace MD5 with a secure password hashing algorithm like bcrypt, Argon2, or PBKDF2, which provide resistance against brute-force and rainbow table attacks.

Evidence `accounts.py:14-15` (valid):
```python
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()
```

Investigation trace: submit_conclusion(status=confirmed)
