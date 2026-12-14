# Current state (verified facts only) — 2026-12-13, evening

Ticket records in `project/tickets/` are authoritative; this page summarizes them.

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

## Environment (owner machine)
Intel Mac (i5-10600, 8 GB, macOS / Darwin 23.6). Conda is not installed; a Python 3.12.4 venv `.venv` with
`requirements.txt` is used. Bandit 1.9.4. Semgrep **1.182.1** (1.189.0 has no macOS x86_64 wheel; D-012, proposed).
semgrep-rules commit `42b26ef1bb1f6335270e25cc27133deb16edd416` fetched into `.cache/`. Stock Semgrep needs ~161 s
on the 8-file demo app when the machine is otherwise idle (≈400 s under load), so `.env` sets `SCANNER_TIMEOUT_S=400`.

Model: OpenAI API approved by lecturer + owner (D-011). `.env` (git-ignored): `LLM_PROVIDER=openai_compatible`,
`MODEL_NAME=gpt-4.1-mini`, `ALLOW_PAID_API=true`. `python -m security_agent check --probe-model` → reply "ok"
(14 prompt + 1 completion tokens). Default tests stay offline (mock).

## Verification log (actual runs, 2026-12-13)
| Check | Result |
|---|---|
| `python -m pytest` (before today's changes) | 95 passed (one UI smoke test timed out once at 60 s; passed on re-run) |
| `LLM_PROVIDER=mock python -m pytest -m "not integration"` (after agent E's tests) | 160 passed |
| `LLM_PROVIDER=mock python -m pytest -m "not integration" tests/application tests/development` (after review fixes) | 142 passed, then +10 new tests: 21 passed in the agent/wire/budget files |
| `python -m pytest -m integration` | 1 passed (with Semgrep 1.182.1). Strengthened today to fail if Semgrep cannot run; strengthened version not yet re-run |
| `python -m devtools validate` | 37 tickets, 0 errors (warnings: work before owner authorization / dependencies) |

## Measured development-set results (NOT final; development fixtures, 1 repeat, gpt-4.1-mini, prompt 2026-12-13.1)
Output: `.devstate/eval/dev-gpt41mini-r1/` (48 min wall time, mostly Semgrep).
| Mode | TP | FP | TN | FN | Abstentions | Tokens |
|---|---|---|---|---|---|---|
| A scanners | 2 | 1 | 4 | 3 | – | – |
| B LLM only | 5 | 0 | 5 | 0 | 0 | 10 826 |
| C combined | 2 | 0 | 5 | 3 | 5 | 85 978 |
Mode C failure analysis: every missed vulnerable instance stopped with `tool_budget_exhausted` after the agent kept
searching for a protection that did not exist. Fixed in agent.py/prompts.py (see CHANGELOG 0.3.0); re-runs: prompt .3 → TP 2 / FN 3 (model hedged with `uncertain`);
prompt .4 → TP 5 / FP 0 / TN 5 / FN 0, 0 abstentions (`.devstate/eval/dev-gpt41mini-r4-promptv4/`).

## Held-out benchmark results (measured 2026-12-14; see docs/REPORT.md for the full table)
Run `evaluation/results/benchmark-gpt41mini-p4/` (prompt 2026-12-13.4, 3 repeats, 0 failed/partial runs).
Repeat 0, ALL: A P 0.00 / R 0.00; B P 0.77 / R 0.50 / F1 0.61 (mean 0.67 ± 0.06); C P 1.00 / R 0.40 / F1 0.57
(mean 0.53 ± 0.06). C tokens ≈10× B. This run is the **pilot** (custom rules on, before the freeze; D-013).

## Held-out benchmark
`evaluation/benchmark/`: 40 synthetic cases written by two AI agents (a01–a20 IDOR, p01–p20 path traversal),
44 labelled instances (IDOR 10 vulnerable / 13 safe; path traversal 10 vulnerable / 11 safe; 22 cross-file cases).
Mechanical checks pass (syntax, line ranges, no hint words, labels outside case dirs). **Labels accepted by the owner as written (no
case-by-case review); protocol frozen 2026-12-14 (D-013).** Run once (see results above). The lead saw the agents' per-case pattern summaries (validity note).

## Not done / open
Owner: ticket acceptance, CLAUDE.md
model rule wording. Engineering: SEC-013 real-GitHub test, re-score after label review if labels change, report and presentation
(DOC-002/003, owner's own writing), Chapters 02 and 08. Done 2026-12-14: benchmark run, action SHA pinning, strict PR preview in UI.

## Ticket status summary
13 tickets accepted by the owner (2026-12-14): DEV-001, DEV-002, DEV-004, SEC-001…SEC-010. In `review`: SEC-012,
SEC-014, EVAL-003, UI-001, UI-002, UI-003. In `testing`: SEC-011, SEC-015. In progress: SEC-013, EVAL-001, EVAL-002,
EVAL-004, DOC-001. Backlog: DEV-003, DEV-005…009, SEC-016…018, DOC-002, DOC-003.
