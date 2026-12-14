# Technical debt and known limitations

- **No real model run yet.** Prompts (`security_agent/prompts.py`) are untested against any model; expect
  iteration on tool-use reliability, JSON compliance and quote accuracy, especially with small local models.
- **Discovery heuristics** are simple: IDOR detection relies on id-like parameter names and lookup-like call
  names; path-traversal taint is intra-procedural (inter-procedural flow is left to the agent's tools);
  `random.Random(seed).x()` instance methods are not nominated (Bandit still flags them).
- **Framework coverage:** route detection recognizes decorator names containing route/get/post/…; Django
  URLconf-style routing and class-based views are not recognized as routes.
- **Evidence validation** checks that the quote exists near the cited lines; it cannot check that the
  reasoning is right.
- **Redaction** is regex-based and best-effort; multi-line private keys change line counts.
- **Scanner category mapping** for Semgrep uses CWE metadata and rule-id keywords; unmapped rules are `other`.
- **Snapshot of a dirty git worktree** copies the working tree; the commit SHA is recorded with `dirty=true`.
- **PR scoping** (changed files) is fetched but not yet used to restrict investigation.
- **Read-only snapshot** is enforced with file permissions only (no OS sandbox). Running as root bypasses it.
- **Cost accounting:** remote costs are `unknown` (no price table); tokens are recorded when the server reports them.
- **Comparison matching** (±3 lines, same category+path) can merge two nearby distinct issues.
- Streamlit runs analysis synchronously in the request; long runs block the UI session.
- `devtools` authorization, orchestrator, Git checkpoints and reports are planned, not implemented.

## Deferred review nits (independent review of SEC-012..015 / UI-003, 2026-12-14)
Should-fix items from that review were fixed with tests; these minor items are deferred to the end:
- SEC-012: recorded scanner fixtures are not cross-checked against the current demo source lines;
  `test_regression_categories.py` patches the global `subprocess.run` (safe only because snapshots are taken first).
- SEC-013: `fetch_pr_context` reads the head SHA before listing files; re-read it afterwards to catch a push in between.
- SEC-013: the "not investigated (outside PR changed-file scope)" label is not covered by a test with real scanner
  findings; `coverage.candidates_total` excludes out-of-scope candidates (count only in `status_detail`).
- SEC-013: in `run_comparison` on a PR snapshot only mode C is scoped; the comparison output does not say so.
- SEC-013: a cache hit rewrites the shared `snapshot.json` metadata (last fetch context wins for that snapshot id).
- SEC-014: legacy `pr.build_review_preview` is dead code without sanitisation; deprecate/remove.
- SEC-015: the workflow YAML test skips workflows without a `pull_request` trigger, checks 4 substrings instead of
  any `${{` in `run:`, and does not assert SHA pinning.
- UI-003: `metrics_per_repeat[i]` is the i-th *scored* repeat but is labelled "repeat i".
- Old entry above "PR scoping is fetched but not yet used" is outdated: scope is used by mode C since 0.3.0.

## Deferred SEC-016 review nits (2026-12-14)
- `prompts.wrap_tool_output` escapes `</untrusted_tool_output` case-sensitively (`</UNTRUSTED_TOOL_OUTPUT>` passes);
  changing it would alter frozen prompt behaviour, so deferred. In remediation the finding title/rationale (model
  output that may quote repository text) sit outside the untrusted wrapper.
- `remediation.parse_unified_diff` ends a hunk at any line starting with `--- `, so removing a SQL-style `-- ` comment
  line is misread as a file header (false rejection only).
- No CLI/dashboard entry point for patch proposals yet (API only); SEC-017 (isolated verification) not implemented.
- SEC-017: Flask 3.1.3 was installed into `.venv` to run generated regression tests against the Flask development
  cases; it is listed in `requirements-verify.txt` (verification-only, not in `requirements.txt`). Sandboxed execution needs macOS sandbox-exec.
- SEC-017 (re-review nits): sandbox profile is `(allow default)` with denies; file metadata (stat/size) under $HOME is
  still readable (contents and listings are denied); Mach IPC/launchd not denied — a `(deny default)` allow-list profile
  would be stronger; owner should manually check `launchctl submit` inside the sandbox. CRLF files fail closed (cannot
  be verified). `with_patch`/`with_verification` are not yet wired into a production pipeline.
- SEC-018 (nit): `patch_for_comment` trusts the hunk header `old_start`; safe because stored patches are canonical
  (`canonical_diff`), but a hand-built offset header that still verifies would anchor the suggestion wrongly.
- Publisher (review comments): the privileged workflow installs the six tools at pinned versions but resolves their
  transitive dependencies at run time (no `--require-hashes` lock file). Same-repo insiders with write access could
  post fake bot markers from their own branch workflow to suppress a finding (bot identity is shared). Scanner-only
  runs post nothing (only agent-confirmed findings are eligible). No suggested changes in CI (no Linux sandbox);
  `python -m security_agent.publisher --fix` on macOS produces verified suggestions.

## Found on the first real PR run (SEC-015, 2026-12-15)

- Near-duplicate findings: two candidates for the same bug (Bandit B404 `import subprocess` and B602 `shell=True`
  in `examples/demo_invoice_app/app/export.py`) can each be confirmed as the same command injection, giving two
  almost identical inline comments. Fix idea: merge confirmed findings with the same category, path and
  overlapping lines before building the review.
- The publish job reviews on the default branch's code (by design, `workflow_run`); changes to the publisher only
  take effect after they are merged to `main`.
