# Security review: C · Combined agent

- Run ID: `combined-20261214T164326Z-20798d1d-d7ff`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/account_service/r0` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `20798d1dac0054e9` content hash `53c5862c7b005cb7…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:43:04+00:00, elapsed 22.0s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 10, tool calls 11, tokens 21419, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 3 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 16.9s
- Scanner semgrep [custom] 1.182.1: ok, 1 raw results, 2.3s
- Coverage: 1/1 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | hardcoded_secret | high | `accounts.py:7` | Hardcoded secret key in source code | bandit B105 | valid |
| confirmed | weak_crypto | high | `accounts.py:14` | Use of weak MD5 hash for password hashing | bandit B324 | valid |
| confirmed | insecure_randomness | high | `accounts.py:31` | Use of insecure random for security-sensitive reset tokens | bandit B311 | valid |

### F-c058369ab7ba: Use of insecure random for security-sensitive reset tokens
`accounts.py:31-36` · insecure_randomness (CWE-330) · confirmed · severity high · confidence high

**Rationale:** The function new_reset_token generates password reset tokens using random.choice from the standard random module, which is not cryptographically secure. Password reset tokens are security-sensitive values that must be unpredictable to prevent token guessing attacks. The code does not use a cryptographically secure random generator such as secrets.token_urlsafe or os.urandom. This is a confirmed insecure randomness vulnerability.

**Recommendation:** Replace the use of random.choice with a cryptographically secure random generator, such as the secrets module (e.g., secrets.token_urlsafe) to generate reset tokens.

Evidence `accounts.py:31-36` (valid):
```python
def new_reset_token(username: str) -> str:
    if username not in _users:
        raise KeyError(username)
    token = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(24))
    _reset_tokens[token] = (username, time.time() + RESET_TTL)
    return token
```

Investigation trace: search_code(query=_reset_tokens) → search_code(query=new_reset_token) → read_file_range(path=accounts.py, start_line=1, end_line=20) → read_file_range(path=accounts.py, start_line=30, end_line=50) → search_code(query=random, glob=accounts.py) → search_code(query=reset_password) → read_file_range(path=accounts.py, start_line=39, end_line=47) → search_code(query=new_reset_token, glob=*) → submit_conclusion(status=confirmed)

### F-e86cb5d7b345: Hardcoded secret key in source code
`accounts.py:7-7` · hardcoded_secret (CWE-798) · confirmed · severity high · confidence high

**Rationale:** The source code contains a hardcoded secret key string assigned to the variable SECRET_KEY. Hardcoded secrets in source code can be easily extracted by attackers if the source code is exposed, leading to potential compromise of security mechanisms relying on this key.

**Recommendation:** Remove the hardcoded secret from the source code and load it securely from environment variables or a secrets management system at runtime.

Evidence `accounts.py:7-7` (valid):
```python
SECRET_KEY = "s3cr3t-signing-key-2026"
```

Investigation trace: submit_conclusion(status=confirmed)

### F-e75e3ea5b834: Use of weak MD5 hash for password hashing
`accounts.py:14-15` · weak_crypto (CWE-327) · confirmed · severity high · confidence high

**Rationale:** The code uses MD5 hashing for passwords, which is a fast and cryptographically broken hash function. This makes it vulnerable to brute force and rainbow table attacks. Modern password hashing should use slow, adaptive algorithms like bcrypt, Argon2, or PBKDF2 with a salt.

**Recommendation:** Replace MD5 with a secure password hashing algorithm such as bcrypt, Argon2, or PBKDF2, and include a unique salt for each password.

Evidence `accounts.py:14-15` (valid):
```python
14: def hash_password(password: str) -> str:
15:     return hashlib.md5(password.encode()).hexdigest()
```

Investigation trace: submit_conclusion(status=confirmed)
