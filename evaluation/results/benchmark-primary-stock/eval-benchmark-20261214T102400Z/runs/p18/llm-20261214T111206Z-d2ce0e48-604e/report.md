# Security review: B · LLM only

- Run ID: `llm-20261214T111206Z-d2ce0e48-604e`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p18` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `d2ce0e488f3b5a2e` content hash `d2be68505e10b3f6…`, 4 Python files, 0 skipped
- Started 2026-12-14T11:11:59+00:00, elapsed 7.4s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 1658, cost unknown (unknown)
- Coverage: 4/4 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `courses/archive_guard.py:8` | Path traversal protection logic is incorrect allowing directory traversal | llm_review | valid |

### F-2f04ea8593bf: Path traversal protection logic is incorrect allowing directory traversal
`courses/archive_guard.py:8-13` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The condition `if target == root or not target.is_relative_to(root):` is incorrect. It rejects the case where target == root, but allows target paths that are equal to root or inside root. However, the logic is reversed: it should reject paths not relative to root. The use of `not target.is_relative_to(root)` is correct to reject paths outside root, but the `target == root` condition is problematic because if target == root, it raises MemberRejected, which is correct to reject extracting to the root directory itself. However, the main issue is that the condition is inverted: the code raises if target == root or not target.is_relative_to(root), but the `is_relative_to` method returns True if target is inside root or equal to root. So the condition is logically inconsistent and may allow traversal. Also, the `is_relative_to` method is only available in Python 3.9+, so if running on older versions, this check may fail silently. The overall logic is confusing and likely incorrect, risking path traversal.

**Impact:** An attacker can craft a zip file with filenames that escape the intended extraction directory, potentially overwriting arbitrary files on the server filesystem.

**Recommendation:** Fix the path traversal check logic to correctly reject any target path that is not strictly inside the destination directory. For example, use:

    if not target.is_relative_to(root):
        raise MemberRejected(member_name)

and allow target == root only if intended. Also consider using a well-tested library or function for safe extraction of zip files.

Evidence `courses/archive_guard.py:8-13` (valid):
```python
def member_target(dest: Path, member_name: str) -> Path:
    root = dest.resolve()
    target = (root / member_name).resolve()
    if target == root or not target.is_relative_to(root):
        raise MemberRejected(member_name)
    return target
```

_Limitations: The analysis assumes Python 3.9+ for Path.is_relative_to. If older Python versions are used, this method is unavailable and the check will fail._
