# Security review: B · LLM only

- Run ID: `llm-20261214T095603Z-d2ce0e48-6215`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p18` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `d2ce0e488f3b5a2e` content hash `d2be68505e10b3f6…`, 4 Python files, 0 skipped
- Started 2026-12-14T09:55:52+00:00, elapsed 11.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 1762, cost unknown (unknown)
- Coverage: 4/4 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | path_traversal | high | `courses/archive_guard.py:8` | Path traversal protection logic is incorrect allowing directory traversal | llm_review | valid |

### F-2f04ea8593bf: Path traversal protection logic is incorrect allowing directory traversal
`courses/archive_guard.py:8-13` · path_traversal (CWE-22) · confirmed · severity high · confidence high

**Rationale:** The condition in member_target incorrectly rejects paths that are equal to root but allows paths that are subdirectories of root. However, the logic is reversed: it raises MemberRejected if target == root or target is not relative to root. This means if target is a subpath of root, is_relative_to(root) returns True, so not is_relative_to(root) is False, so the exception is not raised. But if target == root, it raises the exception. This means the root directory itself is rejected, but any subdirectory is accepted. This is intended to prevent directory traversal. However, the condition is incorrect because it allows paths that are equal to root or subdirectories, but the check should be that target is within root (including root). The logic should be if not target.is_relative_to(root): raise. But the current code raises if target == root or not target.is_relative_to(root), which means it rejects the root directory itself but allows paths outside root that are not relative to root. This is contradictory and likely a logic bug. Actually, the condition is if target == root or not target.is_relative_to(root): raise. But target == root means the path is exactly the root directory, which should be allowed. The main problem is that is_relative_to returns True if target is a subpath of root, but target == root is not considered relative to root. So the code rejects the root directory itself but allows paths outside root that are not relative to root. This is a logic error. The correct check should be if not target.is_relative_to(root): raise. The current code allows directory traversal attacks because it does not properly reject paths outside the root directory.

**Impact:** An attacker can craft a zip file with filenames that escape the intended extraction directory, potentially overwriting arbitrary files on the server filesystem.

**Recommendation:** Fix the condition in member_target to correctly reject paths outside the destination directory. Use if not target.is_relative_to(root): raise MemberRejected(member_name). Remove the target == root check because the root directory itself is a valid extraction target.

Evidence `courses/archive_guard.py:8-13` (valid):
```python
def member_target(dest: Path, member_name: str) -> Path:
    root = dest.resolve()
    target = (root / member_name).resolve()
    if target == root or not target.is_relative_to(root):
        raise MemberRejected(member_name)
    return target
```

_Limitations: The analysis assumes that Path.is_relative_to is the standard pathlib method available in Python 3.9+. If the environment uses a different version or a custom method, behavior may differ._
