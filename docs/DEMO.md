# Live demo script (DOC-003) — 10–12 minutes

Presentation 18 December 2026. This is the demo part only (the 15-minute outline is in docs/REPORT.md).
Every number below is copied from docs/REPORT.md / docs/CURRENT_STATE.md or read from a results file; do not
round them differently on slides.

**How this script was checked (2026-12-14).** Every command marked **[rehearsed]** was run on the owner's
machine with `LLM_PROVIDER=mock` (offline, no model request) and exited 0; rehearsal output went to a scratch
folder via `--out`/`--store`, so paths printed during the real demo will differ. Commands marked
**[pre-run, not rehearsed here]** use the real model (paid OpenAI requests, D-011) and were not run while
writing this script. Anything the real model will say on the demo app is therefore **not known in advance**:
narrate what appears, do not promise a specific verdict.

---

## 0. Setup checklist (do this 30–45 min before)

1. **Close heavy apps; quit Docker Desktop** (menu bar whale → *Quit Docker Desktop*). The machine has 8 GB;
   stock Semgrep took ~161 s on the demo app when idle and ≈400 s under load (CURRENT_STATE). In the
   2026-12-14 rehearsal with Docker not running, Semgrep stock took 24.9 s and the whole offline A+B+C CLI run
   31 s. Timing varies a lot, so never run mode A cold in front of the audience.
2. **Terminal 1 — environment** [rehearsed]
   ```bash
   cd ~/Desktop/agentic-security-project
   source .venv/bin/activate
   python -m security_agent check          # sends no model request
   ```
   Expect: `bandit 1.9.4`, semgrep `1.182.1`, `local_stock_rules_present: true`. With your `.env` you should
   see `provider: openai_compatible`, `model_name: gpt-4.1-mini`, `model_calls_allowed: true`. (Rehearsed only
   as `LLM_PROVIDER=mock python -m security_agent check`, which shows `provider: mock` and gate reason
   "mock provider (no network, no cost)".) Do **not** run `--probe-model` on stage.
3. **Pre-run a real backup comparison** [pre-run, not rehearsed here; paid, a handful of requests]
   ```bash
   python -m security_agent examples/demo_invoice_app --mode all --out .devstate/demo-backup
   ```
   Keep the printed `comparison written to …` folder; its `report.md` is your "prerecorded real run" if the
   network fails. Note its elapsed times: that tells you how long B and C take live. (As of 2026-12-14 every
   stored run in `.devstate/runs/` is mock; there is no real-model run on the demo app yet.)
4. **Terminal 2 — dashboard, warm the scanner cache** [pre-run, not rehearsed here with the real model]
   ```bash
   source .venv/bin/activate
   streamlit run security_ui/app.py --server.address localhost      # http://localhost:8501
   ```
   In the browser: *1 · Repository* → *Demo repository* → **Pull latest code / pin snapshot** →
   **🛡️ Traditional scan (A)**. Wait until the status box says *Finished*. Scanner output is cached inside
   the Streamlit process per snapshot (`pipeline.scan_cached`), so the live *Run comparison* later reuses it
   and only B and C take time. **Do not restart Streamlit** after this. Reloading the browser tab clears the
   cards but not the cache.
   (Rehearsed offline: `LLM_PROVIDER=mock streamlit run security_ui/app.py --server.address localhost
   --server.port 8599` started headless and printed its URL; a headless AppTest pull → *Run comparison* →
   *Load metrics* ran without exceptions, comparison 22.4 s.)
5. **Evaluation metrics tab check:** open *Evaluation metrics*, pick
   `evaluation/results/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z` → **Load metrics** once, so
   you know it loads (it is listed automatically). [rehearsed via AppTest]
6. Have `examples/demo_invoice_app/app/routes_invoices.py` and `app/storage.py` open in VS Code, font enlarged.
7. Check `docs/CURRENT_STATE.md` once more for the status of the benchmark numbers (see section 3).

---

## 1. Demo steps (≈ 11 min)

| # | Time | Do / command | What the audience sees | Talking point |
|---|---|---|---|---|
| 1 | 0:00–0:45 | Dashboard header (already open). | Title *Security Analysis Dashboard*; banner `Model backend: gpt-4.1-mini at api.openai.com (remote endpoint explicitly allowed)` (MOCK warning if you are on the fallback). | "One tool, three modes, one pinned snapshot. The paid-API gate is checked in code before any model call; the banner tells you which backend is live." |
| 2 | 0:45–2:00 | VS Code: `routes_invoices.py` lines 13–36, `storage.py` lines 10–21. (Terminal alternative [rehearsed]: `sed -n '13,36p' examples/demo_invoice_app/app/routes_invoices.py` and `sed -n '10,21p' examples/demo_invoice_app/app/storage.py`.) | `view_invoice` loads `db.get_invoice_by_id(invoice_id)` with only `@login_required`; `view_invoice_v2` queries by invoice id **and** user id; `invoice_summary` has no decorator but calls `require_invoice_owner`. `read_attachment` joins + `normpath`s a user filename; `read_report` resolves and checks `is_relative_to`. | "These are the two classes we target: missing object-level authorization (IDOR) and path traversal. Look-alikes differ by one check, sometimes in another file. A scanner sees syntax; the question is whether the protection exists." |
| 3 | 2:00–2:45 | *1 · Repository* → *Demo repository* → **Pull latest code / pin snapshot**. | Snapshot `c55721cc9784c374`, commit `n/a`, Python files `8`, skipped `0` (rehearsed values). | "Everything runs on a read-only, content-addressed snapshot; repo code is never executed. Same snapshot id for A, B and C makes the comparison fair." |
| 4 | 2:45–5:00 | *2 · Run* → **⚖️ Run comparison (A+B+C)**. [live with the real model: not rehearsed] | Status box with stage messages: `[A] running Bandit and Semgrep`, `[A] completed: 4 normalized findings (5 before dedup)` (fast: cached), `[B] standalone LLM review …`, `[C] indexing source and discovering candidates`, `[C] investigating 1/12 …`. Then three cards with status, findings, time, tokens. | "A is Bandit + Semgrep. B is the model with the whole source in one prompt, no tools. C gets scanner findings plus its own candidates and investigates each with read-only tools under a budget of 8 tool calls. More findings is not better accuracy." While C runs: explain the forced final conclusion and the evidence validator. |
| 5 | 5:00–6:00 | **Comparison** tab. | Same-snapshot / same-config flags; cluster table with A/B/C status per location. Mode A (verified, deterministic): 4 findings — Bandit B311 at `forecast.py:7`, `forecast.py:17`, `tokens.py:9` (insecure randomness) and one Semgrep maintainability finding at `auth.py:36`; **none** at the IDOR or path-traversal locations. | "The scanners flag random numbers, but not the missing ownership check or the traversal. C's candidate discovery is deterministic code, not the model: in rehearsal it nominated 12 candidates including `routes_invoices.py:13/22/31` and `storage.py:12/21/27`." |
| 6 | 6:00–7:30 | **Findings & evidence** → filter category `path_traversal` → open `app/storage.py` (`read_attachment`); then open the `missing_object_authorization` finding for `view_invoice` and the one for `invoice_summary`. | Path/lines, evidence code blocks with validation status, rationale, impact, recommendation, limitations, and (mode C) the tool trace. | "Every quoted line is checked against the snapshot; a *confirmed* finding without valid evidence is downgraded to *uncertain*. The trace shows *why*: which files the agent read to look for an ownership check." Read out C's actual status for the look-alike; do not predict it. |
| 7 | 7:30–8:00 | **Benchmark** tab. | Per-instance outcomes for the labeled demo snapshot. | "This is development data I built the tool on — a sanity check, not a result." |
| 8 | 8:00–10:30 | **Evaluation metrics** → select `…/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z` → **📊 Load metrics**. Step the *Repeat* box 0 → 1 → 2. | Header: dataset `benchmark`, provider `openai_compatible`, model `gpt-4.1-mini`, prompt version `2026-12-13.4`, repeats 3. Per-mode table (runs scored 40/40, 120/120, 120/120; F1 mean 0.67 / 0.53; tokens). Per-category table with TP/FP/TN/FN, precision, recall, F1, FP rate. | Section 3 numbers. "Scanners find none of these flaws. The agent is the most precise mode — zero false positives in 120 runs — but misses more, and costs about ten times B's tokens." |
| 9 | 10:30–11:15 | **Export / PR preview** → *Preview from mode* `combined`. | JSON payload of a GitHub review; blocking reasons / excluded findings if any. | "The PR review is only a preview: findings need *confirmed* + validated evidence to be included, and nothing is ever published automatically." |
| 10 | 11:15–12:00 | Close. | — | Limitations (section 4), then hand over to the results slides. |

If B/C are still running at 5:00, switch to the Evaluation metrics tab (step 8) and come back.

---

## 2. Fallback path (fully offline)

Use this if the network, the OpenAI API or the time budget fails. Say out loud: **"This is the offline mock
backend; B and C output is ILLUSTRATIVE, not a model result."**

1. Stop the dashboard (Ctrl-C in terminal 2) and restart it on mock [rehearsed]:
   ```bash
   LLM_PROVIDER=mock streamlit run security_ui/app.py --server.address localhost
   ```
   The header shows the yellow **MOCK** warning. Pull the demo snapshot and run **Run comparison (A+B+C)**.
   Mode A is real (cold start: allow 25 s–7 min, see setup step 1). B shows 0 findings and C shows 12 findings,
   all `uncertain` with rationale "Mock provider: deterministic placeholder. No vulnerability assessment was
   performed." — the cards say MOCK/illustrative. Use it to show the workflow, the snapshot, the real scanner
   output and the real candidate discovery, never C's verdicts.
2. CLI equivalent if the dashboard misbehaves [rehearsed, 31 s, exit 0]:
   ```bash
   LLM_PROVIDER=mock python -m security_agent examples/demo_invoice_app --mode all --provider mock
   ```
   Prints `[scanner] status=completed findings=4`, `[llm] status=completed findings=0 (MOCK/illustrative)`,
   `[combined] status=completed findings=12 (MOCK/illustrative)` and the folder with `comparison/report.md`.
3. **Measured results need no network**: *Evaluation metrics* → load
   `evaluation/results/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z` exactly as in step 8. These are
   real gpt-4.1-mini numbers read from `metrics.json`. The page header still shows the MOCK backend warning, but
   the metrics view itself shows no ILLUSTRATIVE banner, because no mode in that folder ran on mock. Terminal alternative [rehearsed]:
   ```bash
   cat evaluation/results/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z/report.md
   ```
4. Optional — show what the mock banner on the metrics view looks like [rehearsed, <2 s, exit 0]:
   ```bash
   LLM_PROVIDER=mock python -m security_agent.evaluation evaluation/development/ground_truth.json \
       --modes llm --provider mock --out .devstate/eval/mock-demo
   ```
   Load that folder in *Evaluation metrics*: **ILLUSTRATIVE (mock)** and "not a held-out benchmark" banners.
   Never put this output in `evaluation/results/`.
5. If you have the backup from setup step 3, open its `report.md` and call it "a prerecorded real run from
   <date/time>".

---

## 3. Key measured numbers (copy exactly)

**Status of these numbers — check before presenting.** Source run:
`evaluation/results/benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z/` (`report.md`, `metrics.json`,
`failure_analysis.md`). docs/REPORT.md and docs/CURRENT_STATE.md describe it as "labels pending owner review,
protocol not yet frozen". Since then docs/DECISIONS.md D-013 (2026-12-14) froze the protocol and states:
"The 2026-12-14 09:05 benchmark run (custom rules on, before the freeze) is a pilot, not the primary result."
`metrics.json` confirms `custom_semgrep_rules: true` for that run. So: **if a primary (stock-only) run exists
by 18 December, present its numbers instead; otherwise present these as the pilot run and say so.**

Setup: gpt-4.1-mini via OpenAI API (D-011), temperature 0; Bandit 1.9.4, Semgrep 1.182.1 with pinned
semgrep-rules 42b26ef (D-012); Intel Mac, 8 GB; per-candidate budget 8 investigation tool calls; prompt
version 2026-12-13.4. 40 cases, 44 instances (20 vulnerable, 24 safe), 3 repeats for B/C, 53 min wall time,
0 failed/partial runs.

| Mode | TP | FP | TN | FN | Precision | Recall | F1 (rep. 0) | F1 mean ± sd (3 rep.) | Tokens (all runs) |
|---|---|---|---|---|---|---|---|---|---|
| A scanners | 0 | 1 | 23 | 20 | 0.00 | 0.00 | n/a | n/a | – |
| B LLM only | 10 | 3 | 21 | 10 | 0.77 | 0.50 | 0.61 | 0.67 ± 0.06 | 180 735 |
| C agent | 8 | 0 | 24 | 12 | 1.00 | 0.40 | 0.57 | 0.53 ± 0.06 | 1 802 772 |

- Per category (rep. 0): IDOR — B TP 5/FP 2, C TP 3/FP 0; path traversal — B TP 5/FP 1, C TP 5/FP 0.
- C misses over all repeats: 38 = 15 never nominated by discovery (12 IDOR), 18 investigated and wrongly
  dismissed, 3 mixed, 2 uncertain; 90/150 C investigations used the full tool budget.
- B misses are mostly `uncertain` (19); all 9 B false positives are on cross-file safe code.
- Counting `uncertain` as positive: B 53/60, C 27/60 TP over all repeats.
- C tokens ≈10× B. Median per run (failure_analysis.md): B 1459.0 tokens / 5.1 s; C 13530 tokens / 10.6 s;
  A 20.8 s.
- Development story (development fixtures, tuned on — not results): mode C r1 (prompt 2026-12-13.1) 2/0/5/3
  with 5 abstentions, every miss "tool budget exhausted while searching for a non-existent check"; r4
  (prompt 2026-12-13.4) 5/0/5/0, 0 abstentions, and the evidence validator dropped one fabricated line range.

One-sentence reading (REPORT.md): scanners find none of these flaws; the agent is the most precise mode
(0 false positives in 120 runs) but recall is limited by candidate discovery and by dismissals under a tight
tool budget, at ~10× B's tokens.

---

## 4. Limitations to state (honestly, ≈45 s)

- **Synthetic, small benchmark:** 40 cases / 44 instances, written by two AI agents for this project;
  real-world code is messier. One instance moves per-category recall by several points.
- **Labels:** the owner accepted all 40 labels as written, without case-by-case review (EVALUATION.md freeze
  record); the lead agent saw per-case pattern summaries.
- **Same author family:** benchmark, heuristics, prompts and custom rule all come from Claude-based agents —
  possible bias in C's favour. Discovery heuristics target exactly these two categories.
- **Pilot status:** the numbers shown come from the pre-freeze run with custom Semgrep rules on (section 3).
- **One model** (gpt-4.1-mini), temperature 0 but not deterministic; 3 repeats only. No significance tests
  shown here (Wilson intervals / McNemar are approved in D-013 but are not in these results files).
- **Scanner baseline** is stock rules, not tuned for authorization; Semgrep 1.182.1 instead of the pinned
  1.189.0 (D-012).
- **Cost** is reported as tokens; there is no measured price (cost_kind `unknown`).
- **No exploitability proof**, no patching (Chapter 08 not implemented), PR comments are preview only.

---

## 5. Likely examiner questions

| Question | Short answer |
|---|---|
| Why does mode A score zero? | Stock Bandit/Semgrep rules hardly target object-level authorization or these traversal patterns; A is a reference for what conventional scanners report, not a tuned competitor. In this run even the project's custom rule was on and A still had 0 TP. |
| B has a higher F1 than C — so is the agent pointless? | On these small cases the whole source fits B's prompt, so full context is cheap. C is the most precise (P 1.00, 0 FP in 120 runs) but loses recall: 15 of 38 misses were never nominated by discovery and 18 were dismissed after investigation, with 90/150 investigations hitting the 8-call budget. That is the honest answer to the research question so far. |
| Is precision 1.00 meaningful with 8 TPs? | It is 8 TP and 0 FP in repeat 0 (and 0 FP across all 120 C runs); with this n it is indicative, not statistically strong. |
| Did you tune on the benchmark? | No. Prompt 2026-12-13.4 was fixed on development data before the benchmark run; changing discovery or budget now would need a new held-out set. Threat: the lead saw per-case pattern summaries. |
| How do you stop hallucinated evidence? | Every quote is checked against the pinned snapshot at the cited lines; *confirmed* without valid evidence becomes *uncertain* before scoring. In development r4 it dropped one fabricated line range. |
| What does *uncertain* count as? | Negative in the primary metric (abstention). Counting it as positive: B 53/60, C 27/60 TP over all repeats. |
| What about prompt injection from the scanned repo? | Source is redacted and wrapped as untrusted data; tools are read-only and confined to the snapshot; repo code and hooks are never run; nothing is published to GitHub automatically. |
| Why gpt-4.1-mini, and what did it cost? | Approved by lecturer and owner (D-011). Tokens: B 180 735, C 1 802 772 for all runs; no price table in the code, so no measured cost. |
| How reproducible is it? | Temperature 0, 3 repeats: F1 sd 0.06 for both B and C. Model id, prompt version, scanner versions, limits and snapshot hash are stored in every result. |
| Would it work on real repositories? | The pipeline accepts approved GitHub repos and PRs (changed-file scope), but it has not been evaluated on real code. |
| Why are the scanners so slow? | Stock Semgrep on an 8 GB Intel Mac: ~161 s idle, ≈400 s under load for 8 files; Semgrep 1.182.1 because 1.189.0 has no Intel-Mac core binary. |
