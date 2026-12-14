# Report and presentation outline (DOC-002 / DOC-003)

Only measured results may appear. Nothing below is a result.

## 10-page report
1. Introduction & motivation (1 p): scanner limits on authorization and cross-file flows; research question.
2. Architecture & design (2 p): snapshot → scanners → candidates → bounded tool loop → evidence validation;
   three modes; security boundaries (untrusted data, read-only tools, paid-API gate).
3. Implementation (2 p): tools, discovery heuristics, schema, evidence validation, dashboard, GitHub workflow.
4. Results & evaluation (3 p): dataset, protocol, per-category metrics for A/B/C, abstentions, evidence
   validity, time/tokens, qualitative cases (one TP, one dismissed safe look-alike, one failure).
5. Limitations (1 p): dataset size/synthetic bias, single model, heuristics, no exploitability proof.
6. Conclusion & future work (1 p).

## 15-minute presentation
2 min motivation · 3 min architecture · 5–6 min dashboard demo (demo app: pull → A → B/C → compare →
open IDOR finding and the safe `invoice_summary` look-alike → PR comment preview) · 3 min results ·
1–2 min limitations. Backup: prerecorded real runs, clearly labeled.

## Material collected for writing (facts only, with sources) — 2026-12-14
Use these as raw material; write the report in your own words.

**Setup.** Model gpt-4.1-mini via OpenAI API (D-011), temperature 0; Bandit 1.9.4, Semgrep 1.182.1 with pinned
semgrep-rules 42b26ef (D-012); Intel Mac, 8 GB. Per-candidate budget 8 investigation tool calls.

**Development story (good qualitative section for 4. Results / 5. Limitations).** Source: `.devstate/eval/dev-gpt41mini-r{1,3,4}-*`
(development fixtures only — tuned on, so not results):
| Run | Prompt | Mode C TP/FP/TN/FN | Abstentions | Finding |
|---|---|---|---|---|
| r1 | 2026-12-13.1 | 2/0/5/3 | 5 | every miss: tool budget exhausted while searching for a non-existent check |
| r3 | 2026-12-13.3 | 2/0/5/3 | 4 | forced conclusion works, but model hedged ("uncertain") although its rationale described the flaw |
| r4 | 2026-12-13.4 | 5/0/5/0 | 0 | "uncertain" must name a specific uninspected place; evidence validator dropped one fabricated line range |
Mode B (LLM only, whole files in context) was 5/0/5/0 already in r1 with 10.8k tokens vs ~126k for mode C: on tiny
fixtures full context is cheap; the agent's value has to show on the cross-file benchmark.

**Design points worth explaining.** Evidence validation (quotes checked against the snapshot; confirmed without
valid evidence → uncertain); forced final conclusion turn + budget notes; untrusted-content wrapper and its escape;
paid-API gate; changed-file PR scope; review preview that is never published automatically.

**Validity threats to state.** Benchmark is synthetic and AI-written (2 agents), small (40 cases / 44 instances);
labels reviewed by the owner (pending at time of writing); the lead saw per-case pattern summaries; one model;
Semgrep version deviation; scanner timeouts under machine load (runs marked partial, see EVALUATION.md).

**Pilot benchmark results (held-out, measured 2026-12-14 09:05 UTC with custom Semgrep rules ON, before the protocol freeze; D-013 classifies this run as a pilot. Labels were later accepted by the owner as written, without case-by-case review.)**
Source: `evaluation/results/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z/` (`report.md`, `metrics.json`,
`failure_analysis.md`). 40 cases, 44 instances (20 vulnerable, 24 safe), 3 repeats for B/C, 53 min wall time.
| Mode | TP | FP | TN | FN | Precision | Recall | F1 (rep. 0) | F1 mean ± sd (3 rep.) | Tokens (all runs) |
|---|---|---|---|---|---|---|---|---|---|
| A scanners | 0 | 1 | 23 | 20 | 0.00 | 0.00 | n/a | n/a | – |
| B LLM only | 10 | 3 | 21 | 10 | 0.77 | 0.50 | 0.61 | 0.67 ± 0.06 | 180 735 |
| C agent | 8 | 0 | 24 | 12 | 1.00 | 0.40 | 0.57 | 0.53 ± 0.06 | 1 802 772 |
Per category (rep. 0): IDOR — B TP 5/FP 2, C TP 3/FP 0; path traversal — B TP 5/FP 1, C TP 5/FP 0.
Failure analysis, all repeats: C misses 38 = 15 never nominated by discovery (12 IDOR), 18 investigated and
wrongly dismissed, 3 mixed, 2 uncertain; 90/150 C investigations used the full tool budget. B misses are mostly
`uncertain` (19); all 9 B false positives are on cross-file safe code. Counting `uncertain` as positive: B 53/60,
C 27/60 TP over all repeats.
Reading: scanners find none of these flaws; the agent is the most precise mode (0 false positives in 120 runs)
but recall is limited by candidate discovery and by dismissals under a tight tool budget, at ~10× B's tokens.
These are the frozen-prompt results; changing discovery/budget now would need a new held-out set.

### Primary benchmark results (frozen protocol, D-013) — measured 2026-12-14

Run `evaluation/results/benchmark-primary-stock/eval-benchmark-20261214T102400Z` (stock Semgrep rules only,
`gpt-4.1-mini`, temperature 0, prompt `2026-12-13.4`, 3 repeats for B/C, scanner A once; 0 failed/blocked/partial
runs). Command: `SEMGREP_CUSTOM_RULES=false python -m security_agent.evaluation evaluation/benchmark/ground_truth.json
--modes scanner,llm,combined --repeats 3 --provider openai_compatible --out evaluation/results/benchmark-primary-stock`.
44 labelled instances (20 vulnerable, 24 safe). Repeat 0 with 95 % Wilson intervals (`scripts/stats.py`, file
`stats.md` in the run folder):

| Mode | TP | FP | TN | FN | Recall [95 % CI] | Precision [95 % CI] | FP rate [95 % CI] | F1 (rep. 0) | F1 mean ± sd (3 rep.) | Tokens (all rep.) |
|---|---|---|---|---|---|---|---|---|---|---|
| A scanners | 0 | 1 | 23 | 20 | 0.00 [0.00, 0.16] | 0.00 (0/1) | 0.04 [0.01, 0.20] | – | – | – |
| B LLM-only | 12 | 4 | 20 | 8 | 0.60 [0.39, 0.78] | 0.75 [0.51, 0.90] | 0.17 [0.07, 0.36] | 0.67 | 0.69 ± 0.02 | 180,410 |
| C agent | 6 | 0 | 24 | 14 | 0.30 [0.15, 0.52] | 1.00 [0.61, 1.00] | 0.00 [0.00, 0.14] | 0.46 | 0.46 ± 0.06 | 1,787,824 |

Paired exact McNemar on per-instance correctness (repeat 0): A vs B p = 0.049; A vs C p = 0.016; B vs C p = 0.774
(B and C are not distinguishable on this n). No unmatched scanner/model findings (FP "+unmatched" = 0 for all modes).
Evidence validation: B 45/45 items valid, C 20/20. Abstentions (uncertain): B 20, C 10 over 120 runs each.

Failure analysis (`failure_analysis.md`, all repeats): B misses are mostly `uncertain` on cross-file IDOR cases;
all 9 B false positives are confirmed findings on cross-file *safe* cases. C misses (42 instance-runs): 15 never
nominated (12 of them IDOR), 19 wrongly dismissed, 4 dismissed/uncertain across repeats, 4 uncertain; 86 of 150
C investigations ended in the forced conclusion at the tool budget. C needs ~10× the tokens of B.

Pilot vs primary: the pilot (custom rules on, before freeze) gave B F1 0.61/C 0.57 in repeat 0; the primary run
gives B 0.67/C 0.46. Differences between the two runs are within the repeat-to-repeat variation reported above
and show how unstable single-run numbers are at n = 20 vulnerable instances.

Explanation usefulness (D6): blinded sample drawn with seed 20261214 into
`evaluation/results/benchmark-primary-stock/rating/` — 18 items (10 B, 8 C: C produced only 8 confirmed findings in
repeat 0, fewer than the planned 10). Ratings pending (rater: owner).

Secondary A+custom (D1): `evaluation/results/benchmark-secondary-custom/eval-benchmark-20261214T111715Z`
(`SEMGREP_CUSTOM_RULES=true`, scanner mode only, no model; provider recorded as `mock` because no model is used):
TP 0, FP 1, TN 23, FN 20 — identical to stock-only A. The project's custom path-traversal rule, written while
looking at development cases, finds none of the 10 held-out path-traversal instances.

### Exploratory (outside the frozen protocol): remediation on mode C's confirmed findings
Owner-requested exploratory run of SEC-016/017 on the 8 confirmed mode-C findings of the primary run, repeat 0
(`evaluation/results/benchmark-primary-stock/remediation-exploratory/summary.md`, script
`scripts/remediation_exploratory.py`; labels not in model context; nothing changed after seeing the results).
Patches proposed for 5/8, **verified 0/8**: 3 proposals rejected by the strict diff parser (hunks without context
lines), 3 environment failures (missing `flask_jwt_extended`; a required env var not set in the scrubbed sandbox,
2 runs), 1 wrong generated test, 1 patch failed its own regression test (legitimate request refused). On the
development cases, 1–2 of 3 patches verify. Reading: proposal generation works; automatic verification on unfamiliar
code is limited by dependencies, configuration and the quality of generated tests. Exploratory only, n = 8.

### Illustrative demo (not benchmark): find → patch → verify → re-scan
`evaluation/remediation_demo/` (6 small apps written by the project with 14 planted bugs; `planted.json`), script
`scripts/remediation_demo.py`, 3 runs with `gpt-4.1-mini`: mode A found 10–11 and mode C 10–11 of 14; patches proposed
6 / 10 / 10, verified in the sandbox 2 / 1 / 3; after applying all patches, still reported by A 7 / 2 / 4 and by C
6 / 3 / 3. The apps and bugs were written for this demo by the same project, so these numbers illustrate the pipeline
and are not evidence of real-world effectiveness. SEC-016/017 code was changed for this demo (context-free hunks
accepted when the removed lines are unique, no new dependencies in patches, "patch breaks import" verdict).

Loop variant (illustrative, `scripts/remediation_demo.py --rounds 3`, output
`evaluation/results/remediation-demo/demo-20261214T164243Z`): planted bugs still reported (scanner / agent / either,
of 14) — round 0: 10 / 11 / 12; after round 1: 4 / 2 / 4; after round 2: 3 / 2 / 3; after round 3: 2 / 0 / 2. Patches
were proposed for 11/14 but only 2 were verified by a regression test; the drop in reports means the tools went quiet,
which the project explicitly does **not** treat as proof of a correct fix (SEC-017). Of the 2 remaining reports, one
is a Bandit B603 alarm on a subprocess call that a manual check judged fixed, and one (SSRF) was never confirmed by
the agent and therefore never patched. A manual check found all patched modules still import and the account service
still works. `--only <case>` runs a single case for a 3–5 minute live demo.

### Development history (methodology; owner decision 2026-12-14)
- The project was developed with an AI coding agent (Claude Code, supervised by the owner) in a local folder
  that was not a git repository. It is imported into git as logical commits by component with
  `scripts/build_git_history.sh` (real commit dates at import time, no backdating, AI co-authorship trailers). The
  import commits therefore show the final structure, not the order of day-to-day work.
- The real development log is the ticket system: 37 tickets in `project/tickets/` with timestamps, acceptance
  criteria, test evidence, independent review results and owner acceptance; plus `docs/SESSION_HANDOVER.md`,
  `docs/CURRENT_STATE.md`, `docs/DECISIONS.md` and `docs/CHANGELOG.md`.
- From the first push (the SEC-015 test PR) onwards the history is intended to be fully real: every change through
  a pull request, with `main` protected against direct pushes (repository setting, to be enabled by the owner).

### Secondary external evaluation (added after the freeze): PyGoat pattern bugs
`evaluation/external_pygoat/` — 5 PyGoat labs (MIT licence, comments stripped) plus 5 safe look-alikes written by
the project, 16 instances; run `evaluation/results/external-pygoat/eval-external-pygoat-20261214T174535Z`, strict
scoring, repeat 0: A TP 7 / FP 2 / FN 1 (F1 0.82); B TP 1 / FP 1 / FN 7 (F1 0.20, mean 0.20); C TP 8 / FP 0 / FN 0
(F1 1.00, mean 1.00 ± 0). Side-by-side with the primary (logic-bug) benchmark: `evaluation/results/pattern_vs_logic.md`
(`scripts/pattern_vs_logic.py`). Reading: scanners are strong on pattern bugs (command injection etc.) and blind on
logic bugs (IDOR, path traversal via helpers); mode C keeps the scanners' recall on pattern bugs while removing their
false alarms. B's low score is largely a category effect (its focused prompt reports such bugs as `other`, which strict
scoring does not match). Caveats: added after the freeze (EVALUATION.md §12), n = 16 instances, and PyGoat is public,
so the model may have seen it in training (contamination) — treat as indicative only.

### Optional tooling (lecturer suggestions)
- Dependency audit: `python -m security_agent.deps <path>` runs pip-audit 2.10.1 on exact pins only
  (`--no-deps --disable-pip`, nothing installed); report-only step in the GitHub workflow. This project: 10 pins,
  0 known vulnerabilities (at run time).
- Pre-commit hook: `security_agent/precommit.py` (+ `.pre-commit-config.yaml`, `scripts/install_pre_commit_hook.sh`)
  runs Bandit on staged `.py` files and blocks HIGH-severity findings with at least MEDIUM confidence; evaluation
  cases, examples and test fixtures are excluded.
