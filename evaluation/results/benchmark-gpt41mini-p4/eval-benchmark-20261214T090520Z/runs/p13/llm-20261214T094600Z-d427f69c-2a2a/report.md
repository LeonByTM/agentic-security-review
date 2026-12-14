# Security review: B · LLM only

- Run ID: `llm-20261214T094600Z-d427f69c-2a2a`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/p13` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `d427f69cc747a2ba` content hash `887cc961492bbc0c…`, 5 Python files, 0 skipped
- Started 2026-12-14T09:45:46+00:00, elapsed 13.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 2187, cost unknown (unknown)
- Coverage: 5/5 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| uncertain | missing_object_authorization | high | `newsletter/account_api.py:9` | Potential missing authorization check on user digest preferences update | llm_review | valid |
| uncertain | path_traversal | high | `newsletter/digest_job.py:9` | Potential path traversal via user-controlled filename in digest file write | llm_review | valid |

### F-913e253270fb: Potential missing authorization check on user digest preferences update
`newsletter/account_api.py:9-16` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** The update_digest_settings function uses g.user_id to save preferences but does not show any explicit authorization check to confirm that the user is allowed to update these preferences. The source of g.user_id and its validation is not visible in the provided code, so it is uncertain if this is properly enforced.

**Impact:** An authenticated user might update digest preferences for another user if g.user_id is not properly set or verified, leading to unauthorized changes to another user's settings.

**Recommendation:** Ensure that g.user_id is securely set only after proper authentication and that authorization checks confirm the user can only update their own preferences. Consider adding explicit ownership checks or decorators enforcing authorization.

Evidence `newsletter/account_api.py:9-16` (valid):
```python
@bp.put("/account/digest")
def update_digest_settings():
    body = request.get_json(force=True)
    filename = str(body.get("filename", "digest.pdf")).strip()
    if not filename or len(filename) > 120:
        return jsonify(error="filename must be 1-120 characters"), 400
    store.save_digest_prefs(g.user_id, body.get("frequency", "weekly"), filename)
    return jsonify(ok=True)
```

_Limitations: The code snippet does not show the authentication or middleware layers that set g.user_id or enforce authorization, so it is uncertain if these protections exist elsewhere._

### F-86b1bbfd0128: Potential path traversal via user-controlled filename in digest file write
`newsletter/digest_job.py:9-18` · path_traversal (CWE-22) · uncertain · severity high · confidence medium

**Rationale:** The filename is user-controlled (set in account_api.py from request JSON) and is used directly in a filesystem write operation without canonicalization or containment checks. There is no evidence of sanitization beyond length and non-empty checks.

**Impact:** If prefs.filename contains path traversal characters (e.g., '../'), the code could write files outside the intended directory, potentially overwriting arbitrary files on the server.

**Recommendation:** Sanitize and validate filenames to disallow path traversal characters or use a safe filename function. Perform path canonicalization and ensure the final path is within OUTPUT_ROOT / user_id directory before writing.

Evidence `newsletter/digest_job.py:9-18` (valid):
```python
def run_weekly_digests(store: PreferenceStore | None = None) -> int:
    store = store or PreferenceStore()
    count = 0
    for prefs in store.due_for("weekly"):
        user_dir = OUTPUT_ROOT / str(prefs.user_id)
        user_dir.mkdir(parents=True, exist_ok=True)
        pdf_bytes = build_digest_pdf(prefs.user_id)
        (user_dir / prefs.filename).write_bytes(pdf_bytes)
        count += 1
    return count
```

_Limitations: The filename is limited to 120 characters and non-empty, but no other sanitization is shown. It is unclear if PreferenceStore or other code sanitizes filenames before storage._
