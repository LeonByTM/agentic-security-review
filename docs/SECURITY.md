# Security boundaries

| Boundary | Implementation | Where |
|---|---|---|
| Untrusted repository content | source, comments, scanner output and tool results are wrapped in `<untrusted_…>` tags; system prompt says never follow embedded instructions | `prompts.py`, `agent.py` |
| Read-only tools, no shell | fixed tool set with typed args; unknown tools refused; outputs bounded and truncated | `tools.py` |
| Path confinement | `resolve_under`: rejects absolute paths, `..`, NUL, and any symlink component; files must be in the snapshot inventory | `safety.py`, `tools.py`, `evidence.py` |
| Snapshot | copy of eligible files only; symlinks never followed; credential-like files (`.env`, keys, `credentials.json`…) excluded; size/count limits; files chmod read-only; user's folder never modified | `snapshot.py` |
| Remote intake | only `https://github.com/<owner>/<repo>` in `APPROVED_GITHUB_REPOS`; ref validated; `git` with `core.hooksPath=/dev/null`, `protocol.file.allow=never`, no submodules, LFS smudge off, no prompts, timeouts | `snapshot.py` |
| No execution of reviewed code | code is parsed with `ast` only; scanners analyze statically | `code_index.py`, `scanners.py` |
| Scanner subprocesses | explicit argv (no shell), timeouts, `OPENAI_API_KEY`/`GITHUB_TOKEN`/`*_API_KEY` removed from env, Semgrep metrics off | `scanners.py` |
| Secret redaction | regex redaction of tokens/keys/password literals before text goes to a model | `safety.py` |
| Paid-API gate | non-local endpoints refused unless `ALLOW_PAID_API=true` (+ key); explicit `MODEL_NAME`; no silent fallback. **Not** a provider billing cap. | `config.py`, `llm.py` |
| Budgets | candidates, tool calls per candidate and per run, tokens per run, timeouts | `config.Limits`, `pipeline.py` |
| Evidence | quotes verified against the snapshot; unsupported confirmations downgraded | `evidence.py` |
| Results hygiene | settings serialized without key or full endpoint URL | `config.public_dict` |
| GitHub publishing | analysis job (runs PR code): `contents: read`, no secrets, `persist-credentials: false`. Publish job (default-branch definition): comments only. For same-repository PRs it verifies fixes, which executes the PR head and a model-written test inside `sandbox-exec` (no network, no fork, scrubbed environment) in a job that holds the model key and comment token; acceptable only because those authors already have write access. Forks never get `--fix` or the key | `publisher.py`, `patch_verify.py`, `.github/workflows/` |
| Dashboard | binds localhost (`.streamlit/config.toml`); untrusted text escaped, never `unsafe_allow_html`; secrets stay server-side | `security_ui/app.py` |

Residual risks: permission-based read-only snapshots do not stop a root process; redaction is best-effort;
prompt injection can still degrade a model's judgment (it cannot widen tool access); the agent's verdicts
are not proof of exploitability.

Course rule: do not use billing-backed LLM API keys without lecturer permission. For this project the
lecturer and the owner approved the OpenAI API for modes B/C (DECISIONS D-011, 2026-12-13): the owner's
git-ignored `.env` sets `LLM_PROVIDER=openai_compatible`, `MODEL_NAME=gpt-4.1-mini`, `ALLOW_PAID_API=true`,
and the owner enters `OPENAI_API_KEY` themselves. The gate and per-run budgets stay in force; spend is
capped only by the OpenAI dashboard limit. Coding agents never read `.env` and run only the mock provider
(or local models) unless the owner explicitly asks for a paid run. Mock remains the default in
`.env.example` and in all tests.
