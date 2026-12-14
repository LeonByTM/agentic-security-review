# Session handover — 2026-12-13 (evening, owner machine)

Owner deadline: Tuesday 15 Dec evening (course deadline 18 Dec). Progress is mirrored in the owner's Claude Doc
"Security agent — progress to Tuesday".

## Update 2026-12-14 late night (lead session, VS Code)
- Protocol frozen (D-013, owner "yes to both"); labels accepted as written. Primary benchmark
  `evaluation/results/benchmark-primary-stock/eval-benchmark-20261214T102400Z` (stock rules, 3 repeats, 0 failed):
  repeat 0 A TP0/FP1; B P 0.75 R 0.60 F1 0.67 (mean 0.69±0.02); C P 1.00 R 0.30 F1 0.46 (mean 0.46±0.06).
  McNemar A–B p=0.049, A–C p=0.016, B–C p=0.774. Secondary A+custom: identical to A. Pilot run kept as pilot.
  Stats (D5) `scripts/stats.py`, D6 blinded sample `scripts/sample_explanations.py` -> `rating/` (18 items; owner to rate).
- Chapter 02 implemented (DEV-003/005/006/007/008/009) and verified after four independent review rounds
  (9 blockers fixed, each a regression test). macOS sandbox-exec, deny-by-default writes. No real Claude session
  run through the orchestrator yet.
- Second owner session ("Phoneapp progress tracking") did DOC-001, SEC-016/017/018 (all verified, reviewed).
- Offline suite: 461 passed, 2 deselected; `devtools validate` 0 errors.
- **Owner, urgent: rotate the OpenAI API key** (a real key was found in `.env.example` on 2026-12-15 and blanked;
  `.env` keeps the private copy; put the new key only in `.env`). Run `scripts/check_before_push.sh` before any push.
- Owner: run the 16-ticket acceptance command (chat), push a test PR for SEC-015, write DOC-002, rehearse
  DOC-003 (docs/DEMO.md), rate `evaluation/results/benchmark-primary-stock/rating/rating_sheet.md`.
- Recommended devtools invocation: `python -B -X pycache_prefix=$HOME/.cache/devtools-pyc -m devtools ...`.

## Update 2026-12-14 midday
- Independent read-only review of SEC-012/013/014/015 + UI-003: no blockers; all should-fix items fixed with
  tests (snapshot cache hit no longer leaks an earlier PR's scope into non-PR runs; truncated PR file list
  disables the scope; review-preview prose is HTML/markdown-escaped with URLs defanged; payload validation
  rejects extra/forged markers; duplicate suppression only counts the bot's own comments; findings over the
  inline limit get their own heading; malformed metrics/records files give a clear error in the UI).
- `tests/development/test_tickets.py`: 3 tests assumed the starter state (nothing authorized) and failed after
  the owner accepted 13 tickets; they now build a starter-state copy (assertions unchanged) and also check the
  real repository invariants.
- Offline suite: `LLM_PROVIDER=mock python -m pytest -p no:cacheprovider` -> 191 passed, 1 deselected
  (integration). `python -m devtools validate` -> 37 tickets, 0 errors.
- DOC-001: README/START_HERE commands run offline as written, all exit 0.
- Ready for owner acceptance: SEC-011, SEC-012, SEC-013, SEC-014, UI-001. UI-003 verification passed but its
  dependencies (UI-002, EVAL-004) wait on the benchmark label review. SEC-015 needs the manual test-PR run
  (owner push). Deferred nits: docs/TECHNICAL_DEBT.md "Deferred review nits".

## Done this session
- Environment on the owner's Intel Mac: Python 3.12 venv, Semgrep 1.182.1 (D-012), pinned rules fetched,
  `SCANNER_TIMEOUT_S=400`. OpenAI approved (D-011), `gpt-4.1-mini`, probe OK. SEC-001 evidence recorded.
- First real development run of A/B/C (see CURRENT_STATE.md). Mode C problem found and fixed (forced final
  conclusion, budget notes, balanced absence guidance, prompt 2026-12-13.3). Independent read-only review done;
  its four should-fix items were applied with tests.
- Parallel agents: held-out benchmark (40 cases, EVAL-001), evaluation protocol + docs (EVAL-002, DOC-001),
  GitHub PR scope/preview/workflow (SEC-013/014/015; scope wired into mode C by the lead), regression tests +
  dashboard metrics view (SEC-012, UI-003).
- Bugs fixed: evaluation attributed unmatched positives to the wrong category; integration test did not detect a
  broken Semgrep; untrusted wrapper could be closed by repository text.

## Failed / not done
- A development re-run with prompt .2 was stopped deliberately (the reviewer flagged its wording); first one
  completed (.1). Re-run with .3 running at handover time.
- Editing CLAUDE.md (model rule) was blocked by permissions: owner must update it.
- Strengthened integration test not yet re-run (avoid CPU contention during evaluation runs).

## Next steps
1. Read `.devstate/eval/dev-gpt41mini-r3-promptv3/*/report.md`: check mode C recall AND false positives on safe
   instances (review item 1). If acceptable, record evidence in SEC-009/010; otherwise iterate on development only.
2. Owner: review benchmark labels (`evaluation/benchmark/ground_truth.json`, `label_review`), decide D1–D6 in
   docs/EVALUATION.md, freeze the protocol.
3. Benchmark run with nothing else on the machine (quit Docker Desktop: its VM used ~3.4 cores):
   `python -m security_agent.evaluation evaluation/benchmark/ground_truth.json --modes scanner,llm,combined --repeats 3 --provider openai_compatible --out evaluation/results/<name>`.
   Expect several hours (≈2.5–7 min Semgrep per case).
4. Re-run `python -m pytest -m integration`; switch `security_ui/controller.py` PR preview to
   `github.review.build_pr_review_preview`; pin action SHAs in the workflow.
5. DOC-002/003 (report and presentation) are the owner's own writing; agents may draft technical sections.

## Watch out
- The lead has seen the benchmark agents' per-case summaries: do not tune prompts toward those patterns.
- Running scanners concurrently (or with Docker/Chrome busy) causes Semgrep timeouts → `partial` mode-A runs.
- With the current `.env`, CLI `llm`/`combined`/`all` runs and the dashboard make paid OpenAI calls; use
  `LLM_PROVIDER=mock` for offline work. The API key was pasted into the chat once: owner should rotate it after the deadline.
- An in-session auto-resume job (CronCreate) exists only while this Claude session stays open.

## 2026-12-15 night — owner acceptance run
- Owner ran the 16-ticket acceptance command → 33/37 accepted.
- DOC-001 reverted to `review` by Claude (it depends on SEC-015, still `testing`; Claude wrongly included it in the command). Authorization unchanged; owner re-accepts after SEC-015.
- `devtools validate`: 0 errors, 1 expected warning (DOC-001 waiting on SEC-015). Offline suite: 487 passed.
- Next (owner): Git name/email → `scripts/build_git_history.sh` → `check_before_push.sh` → push → test PR (SEC-015, incl. step 4b secrets/variables) → re-accept DOC-001 → DOC-002 report, DOC-003 demo.

## 2026-12-15 night — first push
- `git init -b main`; repo-local author "Leon Bytyqi" (owner's choice); `scripts/build_git_history.sh` → 15 commits incl. cited result runs.
- `check_before_push.sh` stopped on PyGoat's fake AWS key `AKIA1234567890ABCDEF` (evaluation/external_pygoat_logic, deliberate fixture); exact string allowlisted, nothing else.
- In-repo: 487 passed, `devtools validate` 0 errors. Pushed `main` to github.com/LeonByTM/agentic-security-review (PRIVATE) at the owner's request (needed `http.postBuffer` on retry).
- Owner set: workflow token read-only, secret OPENAI_API_KEY, variables MODEL_NAME, SECURITY_REVIEW_PUBLISH=true.
- Next: owner adds `main` ruleset (require PR); then SEC-015 test PR (`scripts/make_test_pr_branch.sh`).

## 2026-12-15 night — SEC-015 done on GitHub
- Repo public (owner's choice); ruleset `protect-main` active (PR required, no bypass).
- Test PRs: #1 closed (contained the CI fix too); #4 clean, open, NOT to be merged — close after acceptance.
- Fixes found by the real run, merged by the owner: #2 Linux skip of macOS-sandbox tests, #3 publisher prints failure
  reason (redacted), #5 publisher passes PR scope to the pipeline.
- Bot result on #4: COMMENT review with 2 inline comments on export.py:5 (near-duplicates; TECHNICAL_DEBT).
- SEC-015 verification passed → status review. Owner: accept SEC-015 and DOC-001.
