# CLAUDE.md

Follow **[AGENTS.md](AGENTS.md)** (canonical; not duplicated here).

Claude Code specifics:
- Start every session with the prompt in `AI_START_PROMPT.md`; read `docs/CURRENT_STATE.md` and
  `docs/SESSION_HANDOVER.md` before touching code.
- Propose a bounded scope and wait for owner approval before implementing tickets.
- Use a fresh session per ticket where practical; for review, use a separate read-only pass (or subagent)
  that receives the acceptance criteria, the actual diff and actual test output.
- Do not run `--probe-model` or LLM modes against a non-local endpoint. `LLM_PROVIDER=mock` is fine.
- At the end of a session update `docs/SESSION_HANDOVER.md` (what changed, what failed, next step).
