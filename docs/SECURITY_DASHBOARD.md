# Security Analysis Dashboard

Launch: `streamlit run security_ui/app.py --server.address localhost` → http://localhost:8501

## Workflow (implemented)
1. **Repository**: demo app, authorized local folder, approved GitHub repo (+ref) or PR number →
   *Pull latest code / pin snapshot*. Shows snapshot id, commit SHA (or n/a), file counts, fetch time,
   dirty-worktree warning, PR scope size. A new snapshot clears old results.
2. **Run**: Traditional scan (A), LLM-only (B), Combined agent (C), Run comparison (A+B+C) — live stage
   messages in a status box; final state complete/error.
3. **Cards**: per mode status (completed/partial/failed/blocked/error/not run), findings count (`n/a` for
   failed/blocked — never 0), status breakdown, time, coverage, scanner versions/errors, model, tokens, cost
   kind, MOCK label.
4. **Tabs**: Comparison (same-snapshot/same-config flags, clusters with A/B/C status, shared/unique counts);
   Findings & evidence (filterable table; detail with path/lines, evidence code blocks + validation status,
   rationale, impact, recommendation, limitations, tool trace); Benchmark (precision/recall/F1 only for
   labeled snapshots: the demo app and development cases); Evaluation metrics (see below); Export (JSON,
   Markdown, CSV; GitHub review payload preview — never published); Log.
5. **Evaluation metrics** (UI-003): loads an output folder of `python -m security_agent.evaluation DATASET
   --modes ... --out DIR` (`DIR/eval-<dataset>-<UTC stamp>/` with `metrics.json`, `records.json`,
   `instances.csv`, `report.md`, `runs/`). Folders under `evaluation/results/` and `.devstate/eval/` are listed
   automatically; any other folder can be typed in. Shows dataset, provider, model, prompt version (read from the
   per-run `result.json`, since `metrics.json` does not store it), repeats, labeled cases scored; per mode: runs
   scored/failed/partial, abstentions, evidence validity, F1 mean/stdev over repeats, tokens, time; per mode and
   category (selectable repeat): TP/FP/unmatched FP/TN/FN, precision, recall, F1, FP rate = FP/(FP+TN); failed or
   blocked runs listed separately (never counted as negatives). Numbers are read from `metrics.json`, not
   recomputed. An **ILLUSTRATIVE (mock)** banner appears when any LLM mode ran on the mock provider, and a
   "not held-out" note for every dataset other than `benchmark`. Folders without a valid `metrics.json` are refused.

## Presentation workflow
Prepare before the session (not live, may take long): run the evaluation with the permitted backend, e.g.
`python -m security_agent.evaluation evaluation/development/ground_truth.json --modes scanner,llm,combined
--repeats 3 --out evaluation/results`. With `LLM_PROVIDER=mock` the same command works offline but its B/C
numbers are placeholders and the view says so.

1. `streamlit run security_ui/app.py --server.address localhost`; check the backend banner (MOCK warning or the
   configured model and host).
2. **Pull demo**: *Repository* → *Demo repository* → *Pull latest code / pin snapshot*; point out snapshot id and
   file counts.
3. **Run comparison**: *Run comparison (A+B+C)*; follow the stage messages; read the three cards (status, findings
   vs. `n/a`, scanner versions, tokens, MOCK label). Stress that more findings is not better accuracy.
4. **Comparison** tab: same-snapshot flags and clusters (shared vs. unique issues across A/B/C).
5. **Open evidence**: *Findings & evidence* → filter category `path_traversal` → open `app/storage.py`
   (`read_attachment`): validated evidence quotes, validation status, rationale, investigation trace (mode C).
   Contrast with the IDOR route `view_invoice` and the safe `read_report`.
6. **Benchmark** tab: per-instance outcomes for the labeled demo snapshot (development data, not held-out).
7. **Open metrics view**: *Evaluation metrics* → choose the prepared `eval-development-…` folder → *Load
   metrics*; explain dataset/model/prompt version/repeats, per-category precision/recall/F1/FP rate,
   abstentions and failed runs. If the banner says ILLUSTRATIVE (mock), present it as a demo of the pipeline only.
8. Optional: *Export* the JSON/Markdown report and show the (unpublished) GitHub review preview.

## Fixes
On a confirmed finding (modes B and C), **Propose and check a fix** asks the model for a patch and checks it on
copies: it applies and parses, Bandit and Semgrep are re-run before and after (a warning that stays, or a new one
above LOW severity, rejects the patch), the repository's tests must not get worse, and a generated test must fail
before and pass after. The repository is never changed. Test execution needs macOS `sandbox-exec`.

## Not implemented
Publishing PR comments from the dashboard, background/async runs, authentication (local-only tool).

## Verification so far
`tests/ui/test_controller.py` (snapshot consistency, blocked/crash states, benchmark gating, export),
`tests/ui/test_app_smoke.py` (headless render + pull), `tests/ui/test_metrics_view.py` (metrics view controller on
evaluation output written by the real runner with scripted runs, plus a headless `AppTest` that loads mock,
invalid and non-mock outputs). A headless `AppTest` run of *Run comparison* on the
demo with real scanners completed without exceptions (2026-12-13). Not yet viewed in a real browser by the owner (including the
Evaluation metrics tab, which has only been exercised headlessly on synthetic output).
