# Changelog

## Unreleased
- GitHub Action: the comment-posting job runs on macOS and verifies fixes (`--fix`), so it can post one-click
  suggested changes itself (same-repository PRs only). This job now executes the PR head and the generated test
  inside `sandbox-exec`; the earlier statement that it never executes PR code no longer holds. The sandbox was
  checked on a GitHub macOS runner (35 verification tests passed).
- Fix check: Bandit and Semgrep are re-run before and after a proposed patch; a remaining or new warning rejects it
  (lecturer's verification step). Applies to PR suggestions and to the new dashboard fix view. Earlier measured
  remediation results were produced without this rejection rule.
- Test generator: also sees the files the target imports and must sign users in the way the application does; on
  the demo app its ownership tests had failed with 401 (never signed in). Developed against the demo app only.

## 0.3.0 — 2026-12-13 (owner machine, real model, held-out benchmark)
- Environment: Python 3.12 venv on the owner's Intel Mac; Semgrep 1.182.1 (1.189.0 has no macOS x86_64 wheel, D-012).
- Model: OpenAI API approved (D-011); `gpt-4.1-mini` probe succeeded; first real development-set run of modes A/B/C.
- Mode C (SEC-009/010): forced final `submit_conclusion` turn when the tool budget is used up (stop reason
  `concluded_at_budget`), remaining-budget note after each tool result, balanced guidance on absent protections
  (prompt 2026-12-13.3), token budget checked first, forced-turn errors retried once then reported as `llm_error`.
  `chat()` accepts `force_tool`.
- SEC-008 hardening: repository text can no longer close the `<untrusted_tool_output>` wrapper.
- Evaluation: unmatched positives attributed to the finding's own category; `prompt_version` in metrics.json config.
- Held-out benchmark (EVAL-001): 40 synthetic cases (20 IDOR, 20 path traversal), 44 labelled instances; owner label
  review pending.
- GitHub (SEC-013/014/015): PR context + changed-file scope (wired into mode C), strict review preview (no
  publishing), hardened read-only workflow.
- Tests: regression suite (SEC-012), dashboard metrics view + tests (UI-003), agent budget/scope tests; integration
  test now fails when Semgrep cannot run.
- Docs: evaluation protocol (proposed, owner must freeze), README/START_HERE for the owner machine.

## 0.2.0 — 2026-12-13 (starter package)
- Security agent backend: snapshots, Bandit/Semgrep adapters, normalized schema, dedup, AST navigation,
  bounded tools, candidate discovery, OpenAI-compatible + mock backends, mode B/C loops, evidence
  validation, comparison, Markdown/JSON reports, CLI with environment check and model probe.
- Evaluation runner and metrics; 10 development cases; demo app labels; empty held-out benchmark.
- GitHub PR metadata (read-only) and review-comment preview; read-only scanner workflow.
- Security Analysis Dashboard (Streamlit) with tested controller.
- 37 tickets (34 original + 3 proposed UI), schema, validation, development dashboard, devtools CLI.
- Documentation set, VS Code configuration, Conda environment.
