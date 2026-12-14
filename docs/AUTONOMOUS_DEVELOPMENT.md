# Autonomous development infrastructure

**Status (2026-12-14):** chapter 02 is implemented in `devtools/` and tested offline (mock adapter, tmp
repositories, tmp approval store). A real Claude Code session has **not** been run through the orchestrator:
the Claude Code adapter was verified only against the installed CLI's `--version`/`--help` (2.1.345). The
project itself was developed by the owner supervising Claude Code sessions, not by this orchestrator.

## Roles
Owner authorizes and accepts; the deterministic orchestrator (`devtools/orchestrator.py`) controls scope,
scheduling, state and limits; an implementation session (Claude Code headless) writes approved paths; an
independent read-only reviewer session judges criteria + diff + actual test output; the verification runner
executes the ticket's tests. The security review agent (`security_agent/`) is a separate product.

## Components
| Ticket | Module | What it does |
|---|---|---|
| DEV-003 | `devtools/authorization.py` | Approval store **outside the checkout** (`DEVTOOLS_APPROVAL_STORE`, default `~/.config/agentic-security-devtools/approvals.json`; in-repo paths refused). Approvals bind a ticket's **revision hash** (scope fields only), expiry, revocation, scoped `Permissions` (allowed paths, network, model, paid budget, git commit). Chapter approvals freeze membership. HMAC integrity tag (detects naive edits; not a hard guarantee). Owner actions (`authorize`, `revoke`, `accept`) require typing a confirmation on an interactive TTY. `check_changed_paths` enforces allowed paths and always-forbidden paths (`.env*`, keys, `project/tickets/`, `.git`, the store). |
| DEV-005 | `devtools/adapter.py` | `ClaudeCodeAdapter`: verifies the installed CLI's headless interface and flags before use, explicit model required, JSON output, tool allow-lists (read-only sessions: Read/Grep/Glob; write sessions add Edit/Write; never Bash/Web), scrubbed environment (no `OPENAI_API_KEY` or other secrets), timeouts → interrupted, refuses reported paid cost unless the owner allows it. `MockAdapter` for tests. |
| DEV-006 | `devtools/orchestrator.py` | Process lock (O_EXCL, stale lock removed only on request), atomic durable state with per-step resume, selection by **store check** + dependencies + attempts, priority then stable id, with explanations; the loop below; pause/stop flag files; `dry_run` makes no adapter call and no writes. |
| DEV-007 | `devtools/review.py` | Verification runner with restricted environment (mock provider, no keys); reviewer prompt built from ticket criteria, diff and actual test output only (no implementer conclusions, untrusted blocks delimited); reviewer runs read-only; approval requires passing tests and no blocking items; retries within the limit, then blocked. |
| DEV-008 | `devtools/gitops.py` | Local checkpoint commits only when authorized + verified + permitted: stages only listed files, refuses secrets and policy violations, preserves a dirty worktree, `[ID] summary` messages, hooks disabled. No push/merge/remote/reset/stash code exists. |
| DEV-009 | `devtools/limits.py` | Session limits fixed at start (12 iterations / 8 h / 3 attempts / USD 0 defaults, hard ceilings), limit tracker, session reports generated from recorded state, notifications disabled by default (env + owner flag file outside the repo) and limited to counts/ids/status. |

## Loop
lock → validate approvals (store) → inspect Git → pick eligible ticket → fresh scoped session → detect changed
files (hash before/after) → path policy (violation ⇒ ticket blocked, work never reverted) → run the ticket's
tests → independent review → retry within limits or block → re-check authorization on the reloaded ticket →
optional local checkpoint → record evidence **in orchestrator state** (ticket JSON is never written; the owner
accepts with `devtools accept`) → persist → next → session report → release lock.

## CLI
`python -m devtools authorize|revoke|accept <ID>` (owner, interactive), `run --dry-run`, `run --adapter mock`
(illustrative, isolated state), `run --adapter claude --model <m>`, `pause`, `resume`, `stop`, `monitor`,
`report`. State root: `DEVTOOLS_STATE_DIR` (default outside the checkout:
`~/.local/state/agentic-security-devtools/<repo-hash>/`; in-repo paths are refused). Recommended invocation:
`python -B -X pycache_prefix=$HOME/.cache/devtools-pyc -m devtools …` (no bytecode read from or written to the
checkout). A best-effort start-up check refuses to run when a repo-root module shadows a standard-library module
or `devtools/__pycache__` holds unchecked hash-based `.pyc` files. By design the orchestrator cannot modify
`devtools/` itself or repo-root `*.py` (write-denied in the sandbox, changes halt the session); macOS forbids
nested sandboxes, so tests that start their own `sandbox-exec` cannot run inside verification.

## Sandbox (macOS, `devtools/sandbox.py`) — added after two independent review rounds
Verification commands and Claude Code sessions run under `/usr/bin/sandbox-exec` with a generated profile:
file **writes are denied by default** and allowed only in the repository (minus `project/tickets/`, `.git`,
`.venv`, `.env*`), temp directories and devices; the approval store, orchestrator state (kept outside the
checkout, default `~/.local/state/agentic-security-devtools/<repo-hash>/`) and every ancestor of them are
write-denied, so renaming a parent folder is refused. Reads of the store, state, `.env*` and home secrets
(`~/.ssh`, `~/.aws`, …) are denied. Verification has no network; localhost is opt-in per approval
(`devtools authorize <ID> --loopback`). The orchestrator's own git calls ignore global/system git config.
Snapshots fail closed (symlinks, unreadable paths, nested caches are changes/violations); the content recorded
or committed must equal what the reviewer saw. Without `sandbox-exec` real runs need `--unsandboxed`.
Review history: round 1 found 3 blockers (forged diff via in-repo state, ticket tampering, store re-signing),
round 2 found 3 more (parent-folder rename, blind snapshot spots / late processes, git config programs); each
attack is a regression test in `tests/development/test_security_regressions.py` / `test_security_round2.py`.

## Limitations (honest)
- `sandbox-exec` is deprecated and allows reads by default (shell history, keychain/IPC services); temp dirs are
  shared with the owner's processes; a detached (setsid) process can outlive verification (its later edits are
  detected by the equality checks, not prevented). Programs the owner runs outside the sandbox as the same user
  can read the HMAC key — authorization is supervised, not an absolute guarantee. No sandbox on Linux/Windows.
- Fail-closed costs: any unreadable path, outside-pointing symlink or file > 50 MB in the repo blocks tickets;
  a snapshot of this repo takes ~6 s.
- Claude Code 2.1.345 has no `--max-turns`; session length is bounded by the timeout and the iteration limit.
- The real adapter's JSON parsing is tested against a hand-written payload, not a recorded real session.
- A blocked ticket is retried only after the owner revises and re-approves it.
