# START HERE

A step-by-step guide from ZIP to a first supervised Claude Code session. Commands marked
**PLANNED** do not exist yet; they print a notice and change nothing. Facts about "the owner's machine"
refer to the Intel Mac (i5-10600, 8 GB, macOS / Darwin 23.6) on which this package was set up on
2026-12-13.

## 1. Extract and open
1. Unzip `agentic-security-project.zip`; you get one folder `agentic-security-project/`.
2. VS Code → *File → Open Folder…* → that folder. Accept the recommended extensions
   (Python, Pylance, Ruff, Claude Code).
3. Initialize Git (the ZIP has no history) and work on a branch, never directly on `main`:
   ```bash
   git init -b main && git add -A && git commit -m "Import starter package"
   git switch -c dev/agent
   ```

## 2. Python environment
**Option A — venv (used on the owner's machine; Conda is not installed there):**
```bash
python3.12 -m venv .venv            # any Python 3.12 interpreter (owner machine: 3.12.4)
source .venv/bin/activate
python -m pip install -r requirements.txt
```
**Option B — Conda (course standard; not yet run on the owner's machine):**
```bash
conda env create -f environment.yaml
conda activate security-agent
```
In VS Code pick that interpreter (*Python: Select Interpreter* → `.venv` or `security-agent`). Activate
the environment in every new terminal before running the commands below.

**Intel Mac (x86_64) only:** Semgrep 1.189.0 (the pinned version) installs without its `semgrep-core`
binary because there is no macOS x86_64 wheel. Install the newest Intel-Mac wheel instead
(docs/DECISIONS.md D-012, proposed):
```bash
python -m pip install "semgrep==1.182.1"
```

## 3. Scanners and the Semgrep stock baseline
```bash
python scripts/fetch_semgrep_rules.py   # pinned semgrep-rules commit 42b26ef into .cache/ (git-ignored; needs github.com)
python -m security_agent check          # bandit/semgrep versions, rule sources, model gate; sends no model request
```
Without the local rules Semgrep falls back to the registry config `p/python` (needs network to semgrep.dev).

Stock Semgrep is slow on the owner's machine (~161 s for the 8-file demo app). The default scanner
timeout is 180 s; on that machine `.env` sets `SCANNER_TIMEOUT_S=400`. A scanner that times out is
recorded as a tool error and the run becomes `partial` (never "no findings").

## 4. Deterministic tests
```bash
python -m pytest                 # offline, no keys; owner machine 2026-12-14: 371 passed, 2 deselected
python -m pytest -m integration  # real Bandit + Semgrep on the demo app; 1 passed (several minutes on the Intel Mac)
python -m devtools validate      # ticket records: 0 errors required
```
The tests build mock settings explicitly (or set `LLM_PROVIDER=mock`), so an OpenAI configuration in `.env`
does not make them call a model.

## 5. Verify Claude Code
Follow the official setup page: <https://code.claude.com/docs/en/setup> (native installer, e.g.
`curl -fsSL https://claude.ai/install.sh | bash` on macOS/Linux; check the page for Windows). Then:
```bash
claude --version
claude doctor      # diagnoses the installation
```
Programmatic/headless use (needed later for DEV-005) is documented at
<https://code.claude.com/docs/en/headless>. Claude Code usage (your subscription) and the application's
model calls are **separate resources**.

## 6. Model configuration
```bash
cp .env.example .env   # .env is git-ignored; edit it in your editor, never paste its contents anywhere
```
- Default `LLM_PROVIDER=mock`: offline, zero cost, illustrative output only.
- **OpenAI (approved for this project, D-011: lecturer and owner, 2026-12-13).** In `.env` set:
  ```
  LLM_PROVIDER=openai_compatible
  OPENAI_BASE_URL=https://api.openai.com/v1
  MODEL_NAME=gpt-4.1-mini
  ALLOW_PAID_API=true
  OPENAI_API_KEY=            # type your key here yourself; never commit it, never show it to an agent
  SCANNER_TIMEOUT_S=400      # Intel Mac, see section 3
  ```
  Keep the per-run budgets (`AGENT_MAX_CANDIDATES`, `AGENT_MAX_TOOL_CALLS_PER_CANDIDATE`,
  `AGENT_MAX_TOTAL_TOKENS`) and set a spend limit in the OpenAI dashboard: the gate in this code is not
  a billing cap. Keep the written lecturer permission on file for the report.
- Free local alternative: install Ollama, `ollama pull qwen2.5-coder:7b` (or another model), then
  `LLM_PROVIDER=openai_compatible`, `OPENAI_BASE_URL=http://localhost:11434/v1`, `MODEL_NAME=qwen2.5-coder:7b`
  (`ALLOW_PAID_API` not needed for `localhost`).
- Check the configuration without sending anything: `python -m security_agent check`
  (shows `model_calls_allowed` and `gate_reason`; never prints the key).
- Test the connection with one tiny request (owner only — it is a paid call with OpenAI; coding agents
  must not run it against a non-local endpoint): `python -m security_agent check --probe-model`.
  On 2026-12-13 one probe succeeded on the owner's machine.

## 7. Run the agent
With an OpenAI configuration in `.env`, `llm`, `combined` and `all` make paid requests. Add
`--provider mock` for offline runs (a command-line flag or shell variable overrides `.env`).
```bash
python -m security_agent examples/demo_invoice_app --mode scanner                 # mode A, no model
python -m security_agent examples/demo_invoice_app --mode all --provider mock     # A, B, C + comparison, offline
python -m security_agent examples/demo_invoice_app --mode combined                # mode C with the .env model (paid)
python -m security_agent examples/demo_invoice_app --mode all --json              # also print the comparison JSON
```
Other flags (`python -m security_agent --help`): `--github URL [--ref REF] [--pr N]` for an approved
GitHub repository (`APPROVED_GITHUB_REPOS`), `--out DIR` (default `.devstate/runs/`), `--store DIR`,
`--fail-on {none,confirmed,any}` for CI gating.

Evaluation runner (`python -m security_agent.evaluation --help`):
```bash
python -m security_agent.evaluation <ground_truth.json> --modes scanner,llm,combined --repeats N \
    --provider {mock,openai_compatible} --out <dir>

# offline smoke test on development data
python -m security_agent.evaluation evaluation/development/ground_truth.json --modes scanner,llm,combined --provider mock
```
Defaults: `--modes scanner`, `--repeats 1` (mode A always runs once), `--provider` from `LLM_PROVIDER`,
`--out evaluation/results`. Final benchmark runs follow [docs/EVALUATION.md](docs/EVALUATION.md) and only
after the owner has frozen that protocol.

## 8. Dashboards
- **Security Analysis Dashboard** (the demo for your professor):
  `streamlit run security_ui/app.py --server.address localhost` → <http://localhost:8501>.
  It uses the `.env` model; for an offline demo start it as
  `LLM_PROVIDER=mock streamlit run security_ui/app.py --server.address localhost`. The header shows which
  backend is active (MOCK / blocked / model and host).
- **Development dashboard** (tickets): `python -m devtools dashboard` then open `project/dashboard.html`;
  `python -m devtools dashboard --serve [--port 8765]` serves it on 127.0.0.1 (default port 8765).

## 9. Tickets and owner approval
```bash
python -m devtools chapters
python -m devtools status [--chapter 05]
python -m devtools tickets --remaining | --ready | --blocked
python -m devtools ticket SEC-009
python -m devtools validate
python -m devtools run --dry-run       # explains eligibility; no model calls, no writes
python -m devtools authorize SEC-001   # owner only: interactive TTY confirmation, approval store outside the repo (DEV-003)
python -m devtools accept SEC-001      # owner only: requires passed verification + TTY confirmation (DEV-003)
python -m devtools revoke SEC-001      # owner only (DEV-003)
python -m devtools run --adapter mock  # orchestrator with the mock adapter, isolated state (DEV-006)
python -m devtools monitor | pause | resume | stop | report   # orchestrator control and session report (DEV-006/009)
python -m devtools propose             # PLANNED — prints a notice
# chapter 02 is under review: see docs/AUTONOMOUS_DEVELOPMENT.md for its status and limitations
```
Until DEV-003 exists, **you** authorize work in the Claude Code chat ("You may work on SEC-009 within
security_agent/, tests/, examples/, docs/"). Record the approval in the ticket's `authorization` field
yourself. An agent must never set `authorized` or `accepted` on its own.

## 10. First supervised Claude Code session
Open a terminal in the folder, run `claude`, and paste the prompt from [AI_START_PROMPT.md](AI_START_PROMPT.md).
Claude Code should inspect, run tests, propose a small scope and **wait** for your approval.

## 11. Monitoring, checkpoints, interruptions
- Progress: ticket JSON (`verification.evidence`), `docs/CURRENT_STATE.md`, `docs/SESSION_HANDOVER.md`.
- Checkpoints: after tests pass, *you* approve a local commit, e.g. `[SEC-009] Investigate IDOR across files`.
  No pushes, merges or PRs without your explicit request.
- Interrupted session: run `git status` and `python -m pytest`, read `docs/SESSION_HANDOVER.md`, then
  resume. Never let an agent `reset`/`stash` away uncommitted work.

## 12. Avoiding unauthorized costs
- `ALLOW_PAID_API=true` is set only because of D-011 (lecturer + owner approval for OpenAI). Coding
  agents still run only mock or local models unless you explicitly ask for a paid run.
- The gate refuses non-local endpoints while `ALLOW_PAID_API=false`; it is not a provider billing cap.
  Use the OpenAI dashboard spend limit.
- Per-run budgets: `AGENT_MAX_CANDIDATES`, `AGENT_MAX_TOOL_CALLS_PER_CANDIDATE`, `AGENT_MAX_TOTAL_TOKENS`.
- Default tests never call a model. Never commit `.env`, and never paste its contents into a chat.
