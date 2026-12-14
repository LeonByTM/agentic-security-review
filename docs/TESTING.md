# Testing

Activate the environment first (`source .venv/bin/activate` or `conda activate security-agent`).

| Command | What | Network / keys |
|---|---|---|
| `python -m pytest` | unit + UI + devtools tests (default excludes `integration`, `live`) | none |
| `python -m pytest -m integration` | real Bandit + Semgrep on the demo app | none if `.cache/semgrep-rules` exists |
| `python -m devtools validate` | ticket schema, IDs, dependencies, cycles, lifecycle consistency | none |
| `python -m security_agent check` | tool versions, rule sources, model gate (sends no model request) | none |
| `python -m security_agent check --probe-model` | one tiny real model request | **model endpoint** — owner only; paid with OpenAI (D-011); coding agents must not run it against a non-local endpoint |

Last results on the owner's machine (Intel Mac, Python 3.12.4 venv, Bandit 1.9.4, Semgrep 1.182.1 —
see D-012), 2026-12-13: `python -m pytest` 95 passed; `python -m pytest -m integration` 1 passed.

Notes:
- The tests never use the `.env` model: fixtures build `Settings.from_env(env={}, ...)` with the mock
  provider, and the Streamlit smoke tests set `LLM_PROVIDER=mock`. An OpenAI configuration in `.env`
  therefore causes no model calls during tests.
- The integration test uses the default scanner timeout (180 s), not `SCANNER_TIMEOUT_S` from `.env`.
  Stock Semgrep took ~161 s on the demo app on the owner's machine, so the test takes several minutes
  there. It requires the `custom` Semgrep group to run successfully, so a Semgrep install without
  `semgrep-core` (e.g. 1.189.0 on an Intel Mac) fails it.

Test layout: `tests/application/` (config gate, safety, snapshot, schema, scanners with faked subprocess,
tools/discovery, evidence, agent loop with scripted mock, pipeline states, metrics, PR preview, OpenAI
wire format against a local stub server, evaluation runner), `tests/integration/` (real scanners),
`tests/ui/` (controller + headless Streamlit `AppTest`), `tests/development/` (tickets, dashboard).

No `live` tests exist yet. When adding them (e.g. SEC-009 with a real model), mark them
`@pytest.mark.live` and never run them by default. Re-run only failing tests while fixing; never weaken tests.
