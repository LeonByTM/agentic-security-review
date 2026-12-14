# Supervised Claude Code start prompt

Paste this into Claude Code from the project root:

```text
Read AGENTS.md, CLAUDE.md, START_HERE.md, docs/CURRENT_STATE.md, docs/ARCHITECTURE.md and
docs/IMPLEMENTATION_PLAN.md. Inspect the source, `git status`, and the ticket records
(python -m devtools validate; python -m devtools tickets --remaining). Run `python -m pytest` and
`python -m pytest -m integration` and report the actual results, including failures. Do not make paid
API calls; the application uses OpenAI-compatible configuration but ALLOW_PAID_API stays false.

Then propose ONE small bounded execution scope (ticket IDs, files/paths, tests to add, expected
evidence), starting with the security agent foundation and the two core categories (IDOR, cross-file
path traversal), the three-mode evaluation and secure GitHub integration. Wait for my approval before
implementing. After approval: implement incrementally, run the real tests, ask for an independent
read-only review of the diff against the acceptance criteria, update ticket evidence and the relevant
docs, and propose a local Git checkpoint only when I authorize it. Never authorize or accept your own
tickets, never weaken tests, never bypass permission controls, never fabricate results.
```
