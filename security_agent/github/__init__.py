"""GitHub integration: read-only PR context, changed-file scope and review-comment *preview*.

* `pr`     (SEC-013) PR metadata, head/base SHA and changed files with diff hunks (read-only REST, GET only)
* `scope`  (SEC-013) `ChangedFileScope` + `scope_candidates` to restrict/prioritise the investigation
* `review` (SEC-014) evidence-backed review payload preview and pure publish-precondition checks

Publishing comments is intentionally not implemented in this package version; it is a separate,
owner-authorized permission boundary (SEC-014/SEC-015, docs/SECURITY.md).
"""
