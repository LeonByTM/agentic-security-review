# Security review: C · Combined agent

- Run ID: `combined-20261214T164501Z-58ba15f3-e800`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/private/var/folders/c8/swq5mqcd42jf3cmhwhg662hr0000gn/T/remdemo-fgxs_qf4/account_service/r2` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `58ba15f33f0f454a` content hash `bfa35fdd17c272c8…`, 1 Python files, 0 skipped
- Started 2026-12-14T16:44:57+00:00, elapsed 4.2s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 1767, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 1 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 2 raw results, 17.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.4s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | weak_crypto | high | `accounts.py:18` | Use of weak MD5 hash for password hashing | bandit B324 | valid |

### F-4722a5558437: Use of weak MD5 hash for password hashing
`accounts.py:18-19` · weak_crypto (CWE-327) · confirmed · severity high · confidence high

**Rationale:** The function hash_password uses MD5 hashing to hash passwords. MD5 is a fast, outdated cryptographic hash function vulnerable to collision attacks and is not suitable for password hashing because it lacks salting and is computationally inexpensive, making brute-force attacks feasible. Secure password hashing should use algorithms designed for this purpose, such as bcrypt, Argon2, or PBKDF2, which include salting and are computationally expensive to resist brute-force attacks.

**Recommendation:** Replace the use of hashlib.md5 with a secure password hashing library such as bcrypt, Argon2, or PBKDF2. These libraries provide built-in salting and are designed to be computationally expensive to resist brute-force attacks.

Evidence `accounts.py:18-19` (valid):
```python
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()
```

Investigation trace: submit_conclusion(status=confirmed)
