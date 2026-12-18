# Agentic Python Security Review

HSLU · MSc Applied Data Science x AI · DLM03 DevOps and Large Language Models · Leon Bytyqi
Final submission and presentation: 18 December 2026.

An LLM-powered security agent for Python repositories and pull requests. Established scanners
(Bandit, Semgrep CE) handle conventional detection; the agent investigates *context*: where values
come from, whether they are validated, whether authorization is enforced across files, and decides
whether the evidence supports a finding (**confirmed / dismissed / uncertain**). Every cited source
quote is checked against the pinned snapshot.

**Research question.** To what extent can an LLM-powered security agent, equipped with static analysis
and repository investigation tools, improve the detection and contextual assessment of Python security
vulnerabilities compared to traditional static analysis and standalone LLM-based code review?

Three comparable modes run on the **same snapshot**:

| Mode | What runs |
|---|---|
| A · `scanner` | Bandit + Semgrep (stock rules; project custom rules reported separately) |
| B · `llm` | the configured model reviews a fixed, documented source context; no tools, no scanner output |
| C · `combined` | scanner findings + scanner-independent candidate discovery + bounded read-only tool loop + evidence validation |

> **Status (2026-12-14):** backend and Security Analysis Dashboard run end to end with real scanners and
> `gpt-4.1-mini` (OpenAI API approved, docs/DECISIONS.md D-011); offline `python -m pytest` passes
> (371 passed, 2 deselected on 2026-12-14), `python -m pytest -m integration` 1 passed on the owner's machine. The held-out benchmark
> (40 cases) exists, its labels were accepted by the owner and the evaluation protocol in
> [docs/EVALUATION.md](docs/EVALUATION.md) is frozen (D-013). Primary results (stock rules):
> `evaluation/results/benchmark-primary-stock/`, summarized in [docs/REPORT.md](docs/REPORT.md); the earlier
> pilot run is kept and labelled as such. See [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md).

## Quick start

Owner machine (Intel Mac, Python 3.12 venv; Conda not installed):

```bash
python3.12 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install "semgrep==1.182.1"     # Intel Mac only: 1.189.0 has no macOS x86_64 core binary (D-012)
python scripts/fetch_semgrep_rules.py        # pinned Semgrep community rules (42b26ef) -> .cache/ (needs github.com)
python -m pytest                             # unit/UI/devtools tests, offline, no API keys
python -m pytest -m integration              # runs the real Bandit + Semgrep (several minutes on the Intel Mac)
python -m security_agent check               # tool versions, rule sources, model gate (sends nothing)
```

Alternative with Conda (course standard): `conda env create -f environment.yaml && conda activate security-agent`,
then continue with `fetch_semgrep_rules.py`. On an Intel Mac the same Semgrep override applies.

Run the agent (results go to `.devstate/runs/<run_id>/`: `result.json`, `report.md`, raw scanner output):

```bash
python -m security_agent examples/demo_invoice_app --mode scanner                    # A only, no model
python -m security_agent examples/demo_invoice_app --mode all --provider mock        # A, B, C + comparison, offline
python -m security_agent examples/demo_invoice_app --mode all                        # uses .env provider (paid if OpenAI)
LLM_PROVIDER=mock streamlit run security_ui/app.py --server.address localhost        # dashboard, offline
```

> When `.env` sets `LLM_PROVIDER=openai_compatible` (as on the owner's machine), every `llm`, `combined`
> or `all` run and the dashboard's B/C buttons make **paid** OpenAI requests. Add `--provider mock` (CLI)
> or prefix `LLM_PROVIDER=mock` (dashboard) for offline runs. A shell variable takes precedence over `.env`.

Stock Semgrep is slow on the Intel Mac (~161 s for the 8-file demo app), so `.env` there sets
`SCANNER_TIMEOUT_S=400` (default 180); a scanner that exceeds the timeout makes the run `partial`.

## Model backend

`LLM_PROVIDER=mock` (default, and always used by the tests) is an offline placeholder; its output is
labeled *illustrative* everywhere. Real runs use an OpenAI-compatible endpoint
(`LLM_PROVIDER=openai_compatible`, `OPENAI_BASE_URL`, `MODEL_NAME`, `OPENAI_API_KEY`). Local endpoints
listed in `FREE_ENDPOINT_HOSTS` (e.g. Ollama on `localhost`) pass the gate; remote endpoints such as
api.openai.com require `ALLOW_PAID_API=true`. For this project the owner has enabled OpenAI with
`MODEL_NAME=gpt-4.1-mini` after lecturer approval (D-011); setup steps are in
[START_HERE.md](START_HERE.md) §6. The key lives only in the git-ignored `.env`. The gate is not a
billing cap — set a spend limit in the OpenAI dashboard. See [docs/SECURITY.md](docs/SECURITY.md).

## Evaluation

```bash
python -m security_agent.evaluation <ground_truth.json> --modes scanner,llm,combined --repeats N \
    --provider {mock,openai_compatible} --out <dir>
python -m security_agent.evaluation evaluation/development/ground_truth.json --modes scanner,llm,combined --provider mock
```

`--modes` defaults to `scanner`, `--repeats` to 1 (mode A always runs once), `--provider` to the
`LLM_PROVIDER` setting and `--out` to `evaluation/results/`. Output:
`<out>/eval-<dataset>-<timestamp>/{metrics.json,records.json,instances.csv,report.md,runs/}`.
Development data are for debugging only; final results come from `evaluation/benchmark/` under the
frozen protocol ([docs/EVALUATION.md](docs/EVALUATION.md)).

## Development history

The project was developed with an AI coding agent (Claude Code) in a local folder, driven by the ticket workflow in
`devtools/`. On 14 Dec 2026 the code was imported into git as logical commits by component
(`scripts/build_git_history.sh`, real dates, no backdating), so commit timestamps do not reflect the development
timeline. The real development log is the ticket system: `project/tickets/*.json` records for each of the 37 tickets
what was built, when, the tests run, independent reviews and evidence. All changes after the first push go through
pull requests; `main` is protected against direct pushes.

## Repository map

```
security_agent/   backend: snapshot, scanners, findings schema, code_index, tools, discovery,
                  llm, agent (modes B/C), evidence, pipeline, compare, report, evaluation, github/, cli
security_ui/      Streamlit Security Analysis Dashboard (controller.py is UI-independent and tested)
devtools/         ticket validation, development dashboard, read-only developer CLI
project/          37 ticket JSON files (34 original + 3 proposed UI), schema, chapters, dashboard.html
examples/         synthetic demo invoice app (vulnerable + safe look-alikes)
evaluation/       test data and answer files (details below), results/
scripts/          fetch_semgrep_rules.py (pinned stock rules)
tests/            application/, integration/, ui/, development/
docs/             project memory and specifications (start with CURRENT_STATE.md)
references/       supplied project brief (PDF) and labeled summaries
```

### Where the test data lives

Each set has its own folder with the code (`cases/`) and the answer file (`ground_truth.json`). The answer files are never shown to the model.

| What | Folder | Size |
|---|---|---|
| My own benchmark (frozen before the run; all headline results) | `evaluation/benchmark/` | 40 cases, 44 instances (20 vulnerable, 24 safe) |
| PyGoat, pattern bugs (public app I did not write; added after the freeze) | `evaluation/external_pygoat/` | 16 instances (8 + 8 safe) |
| PyGoat, access control (added after the freeze) | `evaluation/external_pygoat_logic/` | 8 instances (4 + 4 safe) |
| Context pairs (same call, dangerous or harmless; added after the freeze) | `evaluation/context_dependent/` | 11 instances (5 + 6 harmless) |
| Fix verification demo (illustrative, not a benchmark) | `evaluation/remediation_demo/` | 6 small apps, 14 planted bugs |
| Debugging data only | `evaluation/development/` | not used for results |
| Saved runs | `evaluation/results/` | |

The invoice app in `examples/demo_invoice_app/` (answers in `evaluation/demo_labels.json`) is only for the dashboard demo. It is not part of any reported number.

Development tooling: `python -m devtools validate`, `python -m devtools dashboard` (writes
`project/dashboard.html`; `--serve` serves it on 127.0.0.1:8765). Step-by-step setup: [START_HERE.md](START_HERE.md).
