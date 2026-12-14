# Evaluation protocol (EVAL-002)

> **Status: proposed — owner must freeze before final runs.**
> Drafted 2026-12-13. Nothing in this document is a result. Items marked **[OWNER DECISION]** must be
> settled (and this banner changed to "frozen on <date>", with the freeze record in section 11 filled in)
> before any final benchmark run. After freezing, changes are allowed only as documented amendments
> (section 12).

The protocol describes what `security_agent/evaluation.py` actually does. Where a quantity is *not*
computed by the runner, it is marked **derived** (computed afterwards from the output files).

## 1. Research question and compared modes

To what extent can an LLM agent with static-analysis and repository-investigation tools (C) improve
detection and contextual assessment of Python vulnerabilities compared with traditional static analysis
(A) and a standalone LLM review (B)? All modes of one case run on the **same snapshot** (D-006).

| Mode | CLI name | What runs | Model |
|---|---|---|---|
| A | `scanner` | Bandit + Semgrep stock rules (semgrep-rules pinned at `42b26ef`, fetched by `scripts/fetch_semgrep_rules.py`), plus project custom rules (`security_agent/rules/custom.yml`) unless `SEMGREP_CUSTOM_RULES=false` | none |
| B | `llm` | one request, fixed source context (D-007), JSON output, no tools, no scanner output | configured model |
| C | `combined` | scanner findings + scanner-independent discovery candidates → bounded read-only tool loop per candidate → evidence validation | same model as B |

Mode C budgets (defaults in `config.Limits`, recorded per run in `result.json` under `config.limits`):
at most 12 candidates (`AGENT_MAX_CANDIDATES`), 8 tool calls per candidate
(`AGENT_MAX_TOOL_CALLS_PER_CANDIDATE`), 80 tool calls per run, 400 000 tokens per run
(`AGENT_MAX_TOTAL_TOKENS`). LLM timeout `LLM_TIMEOUT_S` (default 120 s); scanner timeout
`SCANNER_TIMEOUT_S` (default 180 s; set to 400 on the owner's Intel Mac because stock Semgrep took
~161 s on the 8-file demo app).

**[OWNER DECISION D1] Custom rules in mode A.** Custom Semgrep rules run by default and their findings
are merged into the same deduplicated finding list as the stock findings, so the runner scores them as
part of A. The path-traversal custom rule was written by the project while looking at development cases.
Proposal: primary A = **Bandit + Semgrep stock only** (`SEMGREP_CUSTOM_RULES=false` for the whole final
invocation, which also means C receives stock-only scanner findings), and a separate scanner-only
invocation with custom rules enabled, reported as the secondary result "A+custom".

## 2. Datasets

| Dataset | Path | Use | Claims allowed |
|---|---|---|---|
| Development | `evaluation/development/` (10 cases: IDOR 4, path traversal 4, insecure randomness 2) | building and debugging prompts, discovery heuristics, tools | none (development only) |
| Demo | `evaluation/demo_labels.json` → `examples/demo_invoice_app` (8 instances) | presentation demo, dashboard Benchmark tab | none (development only) |
| Held-out benchmark | `evaluation/benchmark/` | final experiments only | the only source of reported results |

**Held-out benchmark (merged 2026-12-14; labels accepted by the owner, frozen under D-013).**
- 40 cases: 20 IDOR / missing object-level authorization (`cases/a01` … `cases/a20`, category
  `missing_object_authorization`) and 20 path traversal (`cases/p01` … `cases/p20`, category
  `path_traversal`). The split into vulnerable cases and safe look-alikes, and into single- and cross-file
  cases, is taken from the merged labels; it is to be confirmed when `ground_truth.json` is complete.
- Provenance: synthetic code written for this project by AI coding agents (Claude Code) on 2026-12-13
  under the owner's supervision; no third-party code. Licence: same as the repository. If any external
  example (e.g. PyGoat) is added later, it needs a per-case provenance and licence note.
- Case directories have neutral names and contain only application code: no labels, no README that
  states the answer, no comments such as "vulnerable" / "safe" / "TODO: check owner".
- Labels are written to `evaluation/benchmark/parts/*.json` and merged into
  `evaluation/benchmark/ground_truth.json`. Labels never live inside a case directory (D-010).
- Label schema (same as development; read by the runner): per case `case_id`, `path` (relative to the
  dataset file), `single_or_cross_file`; per instance `instance_id`, `category`, `vulnerable`
  (true/false), `locations` (list of `{path, start_line, end_line}`, paths relative to the case
  directory, 1-based inclusive lines), `rationale`. Top level: `dataset` (must be `benchmark`; it names
  the output folder and suppresses the "development data" warning in `report.md`),
  `matching_tolerance_lines` (5), `provenance`.

**Label review by the owner (required before freezing).** The owner reviews every benchmark instance:
category, vulnerable flag, that each location covers the decisive lines (the unchecked lookup / sink and,
for cross-file cases, every file needed to see the flaw or the protection), and the rationale. Corrections
are made before freezing. **[OWNER DECISION D2]** where the review sign-off is recorded (proposal: a
top-level `"label_review": {"reviewed_by": ..., "date": ...}` field in `ground_truth.json`, which the
runner ignores, plus an evidence line in ticket EVAL-001).

**Separation rules.**
1. Prompts (`security_agent/prompts.py`, `PROMPT_VERSION`), discovery heuristics, tools and budgets are
   frozen before the benchmark is run; they are never tuned on benchmark cases or benchmark results
   (AGENTS.md rule 9).
2. Pipeline smoke tests before the final run use the development set or `--provider mock`; benchmark
   results are not inspected before the freeze.
3. A labelling error found after results are seen is fixed only as an amendment (section 12) and
   results are reported for both label versions.

## 3. What enters model context — and what never does

| Mode | Model receives | Mechanism |
|---|---|---|
| A | nothing (no model) | — |
| B | system prompt (`PROMPT_VERSION`); every Python file of the case snapshot in lexicographic path order with line numbers, each file whole if it fits the remaining 60 000-character budget, otherwise omitted and listed as omitted; secret-like strings redacted | `agent.build_fixed_context`, `safety.redact` |
| C | system prompt; one candidate at a time (category, location, and the scanner rule or discovery heuristic that nominated it); the enclosing function (≤ 80 lines) or ±10 lines around it; results of read-only tools over the same snapshot (`list_files`, `read_file_range`, `search_code`, `find_symbol`, `find_references`, `inspect_function`, `inspect_imports`, `get_scanner_findings`); all source text redacted and wrapped as untrusted | `agent.investigate`, `tools.py` |

**Never in model context:** `ground_truth.json`, `parts/*.json`, `demo_labels.json`, instance ids,
vulnerable flags, rationales, results of other runs or other modes (B never sees scanner output), files
outside the case directory. Mechanism: the runner snapshots each case directory on its own
(`snapshot_local(case_dir)`), and every tool path is confined to that snapshot (`safety.resolve_under`).
Verified by `tests/application/test_evaluation_runner.py::test_runner_scores_all_modes_and_keeps_labels_out`.

## 4. Unit of evaluation and matching (as implemented)

The unit is the **labeled instance** (an instance may have several locations, e.g. a route and a
service in another file). TN and accuracy refer to labeled instances, never to all lines of code.

**Positive finding (D-008).**
- A: every finding in the deduplicated scanner output (status `not_investigated`).
- B/C: status `confirmed` **after evidence validation** — a `confirmed` finding whose quotes do not exist
  at the cited lines is downgraded to `uncertain` by `evidence.py` before scoring.
- `dismissed` = negative. `uncertain` = abstention (section 5). In C, scanner findings that were never
  investigated because of the candidate budget keep status `not_investigated` and are **not** positive.

**Category filter.** Only findings whose category is one of the case's labeled categories are scored.
Positive findings of other categories are listed per case as `extra_findings` and not scored. The
category comes from the scanner mapping (Bandit test id / Semgrep CWE metadata; unmapped → `other`) or
from the model. A correct location reported under a different category is a miss.

**Location match.** Same relative `path` (exact string) and:
- exact overlap (score 2): the finding's line range intersects a label location's range;
- tolerance match (score 1): `finding.start_line <= loc.end_line + tol` and
  `loc.start_line <= finding.end_line + tol`, i.e. the gap between the ranges is at most `tol` lines;
- `tol` = `matching_tolerance_lines` from the dataset file (5 in development, demo and benchmark files;
  default 5 if absent).

**Assignment.** Each positive finding is assigned to the one same-category instance with the highest
score over any of its locations; ties go to the first instance in label order. Several findings may
match one instance; the instance still counts once.

**Outcomes.**
- vulnerable instance with ≥ 1 matched positive → **TP**, otherwise **FN**;
- safe instance with ≥ 1 matched positive → **FP**, otherwise **TN**;
- positive of a labeled category that matches no instance → **unmatched_positive**, added to FP for
  precision (`FP_including_unmatched`). In per-category tables it is attributed to the case's *first*
  labeled category (exact for single-category cases, which is the benchmark plan).

## 5. Abstentions, failed and partial runs

- **Primary metrics:** `uncertain` is negative. `abstentions` = number of `uncertain` findings of a
  labeled category in B/C runs; this includes C candidates the agent could not conclude ("not
  assessed": token/tool budget, invalid or missing conclusion, model error).
- **Secondary metric:** `uncertain` counted as positive. The runner stores `score_uncertain_as_positive`
  for every scored run in `records.json`, but `metrics.json` aggregates it only for repeat 0
  (`metrics_uncertain_as_positive_first_repeat`). **[OWNER DECISION D3]** report repeat 0 as implemented,
  or aggregate all repeats (derived from `records.json`).
- **Run status** (`completed` / `partial` / `failed` / `blocked`):
  - `failed` and `blocked` runs get `score = null`, are excluded from all denominators, appear in
    `instances.csv` as `RUN_FAILED` / `RUN_BLOCKED` and are counted in `runs_failed_or_blocked`. They are
    never counted as negatives.
  - `partial` runs are scored and counted in `runs_partial`. Causes: A — one scanner group failed or
    timed out; B — context truncated or malformed findings rejected; C — scanner partial, candidates
    beyond budget, model errors on some candidates, malformed conclusions.
  - Because failed runs are excluded per repeat, repeats can have different denominators; `n_instances`
    per repeat shows this.
- **[OWNER DECISION D4] Re-run rule** (must be fixed before the run to avoid selective re-running).
  The runner has no per-case filter; re-running means re-running an invocation (or a subset dataset
  file placed in `evaluation/benchmark/`). Proposal: if any run is `failed`/`blocked` for an
  infrastructure reason (network, rate limit, HTTP error, timeout, a scanner timeout that makes A
  `partial`), fix the cause and repeat the whole invocation at most once more; report both invocations
  and use the second. Never re-run to improve a scored result.

## 6. Repeats and determinism

- Mode A runs once per case (the runner forces one repeat for `scanner`; the tools are deterministic).
- Modes B and C: `--repeats 3`. Temperature is 0.0 (`Settings.temperature`, fixed in code, recorded as
  `config.temperature`); no seed is sent. Hosted models are not guaranteed deterministic at temperature 0,
  so the repeats measure run-to-run variability.
- Scanner output is computed once per case snapshot within one invocation and shared by A and every C
  repeat (D-006, `pipeline.scan_cached`), so C's variability comes from the model only.
- Recorded automatically: model id (`config.model_name` in `metrics.json`; `model` in each
  `runs/<case>/<run_id>/result.json`), endpoint host (`config.base_url_host`), prompt version
  (`config.prompt_version` in each `result.json`), scanner versions (`scanners[].version`), Semgrep rule
  configs, limits, snapshot id and content hash, run timestamp (`run_at`, UTC).
- Planned values for the final run (D-011): provider `openai_compatible`, endpoint `api.openai.com`,
  model `gpt-4.1-mini`, prompt version as frozen (`2026-12-13.4`).
- Reporting: `metrics_per_repeat` holds every repeat; `f1_mean` and `f1_stdev` (sample standard
  deviation over repeats) summarise overall F1. `report.md` shows only repeat 0 in its table; the
  final report must show mean ± stdev over the 3 repeats (per-category mean/stdev is **derived**).

## 7. Metrics

Computed by the runner (`metrics.json`, per category and `ALL`, per repeat):

| Metric | Definition |
|---|---|
| TP, FP, TN, FN, unmatched_positive | section 4 |
| precision | TP / (TP + FP + unmatched_positive); `n/a` if the denominator is 0 |
| recall | TP / (TP + FN); `n/a` if 0 |
| F1 | 2PR / (P + R); `n/a` if P or R is `n/a` or P + R = 0 |
| runs_total / runs_scored / runs_failed_or_blocked / runs_partial | per mode |
| abstentions | section 5 |
| evidence validity | `evidence_valid` / `evidence_total` over positive findings of labeled categories |
| elapsed_s_total | wall-clock seconds summed over all runs of the mode |
| tokens_total | sum of reported tokens over all runs of the mode (all repeats) |

**Derived** (no script exists yet; computed from `records.json` / `instances.csv` joined with
`ground_truth.json`):
- false-positive rate on safe instances = FP / (FP + TN) (instance-level; unmatched positives reported
  separately);
- single-file vs cross-file breakdown (join on `case_id` with `single_or_cross_file`);
- per-run tokens (`usage.prompt_tokens`, `usage.completion_tokens`, `usage.llm_calls`,
  `usage.tool_calls` in `records.json`) and time per case (median and total per mode);
- **cost**: the code records `cost_kind = "unknown"` for remote endpoints (no price table). Cost is
  estimated as prompt tokens × input price + completion tokens × output price using OpenAI's published
  `gpt-4.1-mini` prices on the run date; the prices and date are written next to the number, which is
  labeled "estimated". The OpenAI usage dashboard may be cited as a cross-check.
- optional **[OWNER DECISION D5]**: 95 % Wilson intervals for recall/precision and a paired comparison
  of modes on the same instances (e.g. McNemar); report counts next to every percentage either way.

**Explanation usefulness** (secondary, manual): rate 20 sampled `confirmed` findings on 0–2
(0 wrong/unhelpful, 1 partially correct, 2 correct and actionable). **[OWNER DECISION D6]** finalize the
rubric and sampling (proposal: 10 from B and 10 from C, repeat 0, drawn with a recorded random seed,
mode hidden from the rater where practical).

## 8. Running the final experiment

Pre-flight (no model request): `python -m security_agent check` — records Python, Bandit and Semgrep
versions, rule sources and the model gate; `python -m pytest` must pass.

```bash
source .venv/bin/activate
python scripts/fetch_semgrep_rules.py          # pinned stock rules (42b26ef) into .cache/
# primary run, assuming D1 = stock-only baseline (paid model calls: owner only)
SEMGREP_CUSTOM_RULES=false python -m security_agent.evaluation evaluation/benchmark/ground_truth.json \
    --modes scanner,llm,combined --repeats 3 --provider openai_compatible --out evaluation/results
# secondary "A+custom" (no model)
SEMGREP_CUSTOM_RULES=true python -m security_agent.evaluation evaluation/benchmark/ground_truth.json \
    --modes scanner --out evaluation/results
```

Each invocation writes `evaluation/results/eval-<dataset>-<UTC timestamp>/` with `metrics.json`,
`records.json`, `instances.csv`, `report.md` and `runs/<case_id>/` (per-run `result.json`, `report.md`,
raw scanner output). Runtime note: every case is scanned separately, and stock Semgrep took ~161 s on
the demo app on the owner's machine, so the scanner pass over 40 cases may take on the order of hours
(to be measured).

## 9. What gets committed

`evaluation/results/*` is git-ignored except its README. For each run cited in the report, commit the
whole output folder explicitly (`git add -f evaluation/results/eval-benchmark-<timestamp>`), together
with: the exact command line, the freeze record (section 11), the output of `python -m security_agent
check`, and `python -m pip freeze`. Never commit `.env`, `.devstate/` (snapshots, ad-hoc runs) or
mock/development runs presented as results. Results contain no key or full endpoint URL
(`config.public_dict`); check before committing anyway.

## 10. Threats to validity

- **Synthetic, AI-written benchmark.** Cases were written by AI coding agents for this project; they
  may be cleaner and more stereotyped than real code, and may not represent real IDOR / path-traversal
  bugs.
- **Same author family.** The benchmark, the development cases, the discovery heuristics, the prompts
  and the custom Semgrep rule were all written by Claude-based agents in the same project; shared
  assumptions can favour mode C (circularity). The owner's label review mitigates labelling errors but
  not this bias.
- **Small n.** 20 instances per category; one instance moves per-category recall by several percentage
  points. Results are indicative, not statistically strong.
- **Single model.** Only `gpt-4.1-mini` (D-011); results do not generalise to other models. Hosted model
  versions can change behind the same id; the run date is recorded.
- **Non-determinism** at temperature 0; three repeats give only a rough variability estimate.
- **Scanner version deviation (D-012).** `requirements.txt`/`environment.yaml` pin Semgrep 1.189.0, but
  the owner's Intel Mac has no wheel with the core binary for it, so Semgrep 1.182.1 is used with the
  stock rules pinned at `42b26ef`. Engine differences may change findings; the version is recorded in
  every `result.json`.
- **Baseline scope.** Stock Bandit/Semgrep rules hardly target object-level authorization; A is a
  reference point for what conventional scanners report, not a tuned competitor. Custom rules written
  by the project (D1) would bias A upward on development-like code.
- **Matching choices.** Category mapping of scanner output and the ±5-line tolerance can turn a
  near-correct report into FN + unmatched FP, or vice versa.
- **Mode C built-in advantage.** Discovery heuristics target exactly the two benchmark categories.
- **Manual ratings** (explanation usefulness) are done by the project author.
- **Cost** figures are estimates from list prices, not invoices.

## 11. Freeze record (to be filled by the owner at freeze time)

| Item | Value |
|---|---|
| Freeze date / by | 2026-12-14, owner decision in the Claude Code chat ("yes to both"); recorded by Claude |
| Decisions D1–D6 | all approved as proposed (docs/DECISIONS.md D-013) |
| Label review sign-off | owner accepted all 40 labels as written, without case-by-case review (`label_review` in ground_truth.json) |
| `PROMPT_VERSION` | `2026-12-13.4` |
| Code state | no git repo; `cat security_agent/*.py security_agent/github/*.py security_agent/rules/custom.yml \| shasum -a 256` = `64ce9a6c3be98a46b0d1442893b1c2e531f5f2c54b5384c743c420ebf3ca9b9f` |
| `ground_truth.json` SHA-256 | `d48639e9d3caf0fd3d8a4dc8b74ead92629e6e06f757848ed2404d2d07929f3f` |
| Model / endpoint | to be filled (planned `gpt-4.1-mini` / `api.openai.com`) |
| Bandit / Semgrep versions, rules commit | Bandit 1.9.4 / Semgrep 1.182.1 (D-012) / semgrep-rules `42b26ef`; Python 3.12.4 |
| Limits and timeouts | max_candidates 12, max_tool_calls_per_candidate 8, max_total_tool_calls 80, max_total_tokens 400000, max_llm_context_chars 60000, llm_timeout_s 120, scanner_timeout_s 400 (also in every `result.json` `config.limits`) |

## 12. Amendments after freezing

Any change after the freeze (label fix, code bug fix, budget change) is written here with date, reason
and whether it was made before or after seeing results. Every mode affected is re-run, and results for
both versions are reported.

- 2026-12-14: the benchmark run `evaluation/results/benchmark-gpt41mini-p4/` (09:05 UTC, custom Semgrep rules ON) was made *before* the freeze and is reported as a **pilot**. Its results were seen before the freeze; no prompt, code or label was changed because of them (the only changes since are SEC-013/014/UI-003 review fixes in PR/GitHub/UI code that is not used by benchmark runs). The primary run follows D1 (stock only).
- 2026-12-14 (after the freeze, owner request): secondary external dataset `evaluation/external_pygoat/` (5 PyGoat labs,
  MIT licence, comments stripped, plus 5 safe look-alikes; 16 instances) and run
  `evaluation/results/external-pygoat/eval-external-pygoat-20261214T174535Z`. Not part of the frozen primary
  protocol; reported separately as secondary. No prompt or code change was made for it. Additional threat to
  validity: PyGoat is public and likely in the model's training data (contamination), and n is very small.

