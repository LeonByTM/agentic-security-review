"""AI coding agent adapter: scoped Claude Code headless sessions plus a deterministic mock (DEV-005).

Two adapters share one interface, ``run(task: SessionTask) -> SessionResult``:

* ``MockAdapter`` - deterministic, no network, no subprocess. Drives the orchestrator/review tests.
* ``ClaudeCodeAdapter`` - starts ``claude -p`` (headless/print mode) with an explicit model, JSON output,
  a tool allow-list and a scrubbed environment.

Verified interface
------------------
The real adapter never guesses flags: ``verify()`` runs ``<binary> --version`` and ``<binary> --help`` and
checks every flag it is going to pass against the installed help text. It was written against
Claude Code 2.1.345, whose help text documents ``-p/--print``, ``--output-format`` (text|json|stream-json),
``--model``, ``--tools``, ``--allowedTools/--allowed-tools``, ``--disallowedTools/--disallowed-tools``,
``--permission-mode`` (incl. ``dontAsk``), ``--no-session-persistence``, ``--strict-mcp-config`` and
``--restricted``. ``--restricted`` and ``--strict-mcp-config`` are **required** (``verify()`` raises
``AdapterError`` without them). That version does **not** document ``--max-turns``; it is therefore treated
as optional: passed only when the installed help lists it, otherwise ``SessionResult.usage
["max_turns_enforced"]`` is False and the hard limit is the wall-clock ``timeout_s``. ``--max-budget-usd``
(documented by 2.1.346) is passed only with ``allow_paid=True`` and a ``max_budget_usd``.

Path-scoped permission rules
----------------------------
The help text of ``--allowedTools``/``--disallowedTools`` documents permission-rule syntax
(``"Bash(git *) Edit"``), so the adapter passes, on top of plain tool names:

* deny rules ``Read(<p>)``, ``Edit(<p>)`` and ``Write(<p>)`` for ``.env``, ``.env.*``, ``**/*.pem``,
  ``**/*.key``, ``project/tickets/**``, ``.git/**`` and ``.devstate/**`` (plus any
  ``SessionTask.deny_read_paths`` as ``Read(...)`` rules, used to hide implementer conclusions from the
  reviewer). Per Claude Code's permission model Edit rules cover every file-editing tool and Read rules are
  applied best-effort to Grep/Glob;
* NOT path-scoped allow rules: the help text shows the rule syntax only with a ``Bash(...)`` example and
  does not document path semantics for ``Edit``/``Write``, so write tasks get plain ``Edit``/``Write``
  and allowed paths are enforced after the session by the orchestrator (snapshot + path check). The deny
  rules above are best effort; the OS-level sandbox (``SessionTask.sandbox_profile``, macOS
  ``sandbox-exec``) is what actually denies the approval store, orchestrator state and ``.env`` reads.

This behaviour is verified **only against the help text**, never with a real session (sessions cost money
and are out of scope for the offline tests). Rule matching semantics (gitignore-style, ``./`` relative to
the working directory) follow Claude Code's documented permission rules.

Boundaries (honest limits)
--------------------------
* Allowed paths are also put into the prompt as instructions; the orchestrator must still validate the
  changed paths after the session (DEV-006/DEV-008) because rule enforcement happens inside Claude Code.
* The tool allow-list is enforced by Claude Code itself (``--tools`` restricts the built-in tool set,
  ``--disallowedTools`` denies the rest, ``--permission-mode dontAsk`` refuses anything not pre-approved,
  ``--restricted`` confines file tools to the working directory). OS-level containment is optional and
  comes from ``SessionTask.sandbox_profile`` (set by the orchestrator on macOS: ``sandbox-exec`` denying the
  approval store, orchestrator state and ``.env`` reads, network allowed for the API); without it the
  Claude Code process is confined only by Claude Code's own tool restrictions.
* With ``allow_paid=False`` (the default) a run is refused unless the model is in ``allowed_models``, and
  any reported cost other than exactly 0 - or a missing cost field - makes the result ``ok=False``. Claude
  Code reports an *estimated* ``total_cost_usd`` even for subscription logins, so in practice real runs
  require an explicit owner decision (``allow_paid=True`` together with an external budget, DEV-009).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from .sandbox import wrap


class AdapterError(Exception):
    """Raised when the adapter cannot run safely (missing flags, no model, mock exhausted, ...)."""


@dataclass
class SessionTask:
    ticket_id: str
    prompt: str
    allowed_paths: list[str]
    workdir: Path
    read_only: bool = False
    model: str | None = None
    max_turns: int = 12
    timeout_s: int = 1800
    #: Extra repo-relative paths/globs the session must not Read (e.g. implementer conclusions for a
    #: reviewer). Emitted as ``Read(./<p>)`` deny rules by the Claude Code adapter.
    deny_read_paths: list[str] = field(default_factory=list)
    #: SBPL profile (see devtools.sandbox); when set, the Claude Code process runs under sandbox-exec.
    sandbox_profile: str | None = None
    #: Per-task paid budget cap; the effective --max-budget-usd is min(adapter cap, task cap).
    max_budget_usd: float | None = None


@dataclass
class SessionResult:
    ok: bool
    output_text: str
    structured: dict | None = None
    usage: dict = field(default_factory=dict)
    interrupted: bool = False
    error: str | None = None
    cost_usd: float | None = None


# --------------------------------------------------------------------------------------------------
# Environment scrubbing (shared with devtools.review)
# --------------------------------------------------------------------------------------------------

#: Variables copied from the parent environment into the child (if set). Everything else is dropped.
BASE_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR",
    "TZ", "SYSTEMROOT",  # SYSTEMROOT is required by Python on Windows
)
#: Extra variables Claude Code itself may need. CLAUDE_CODE_OAUTH_TOKEN is the subscription token created
#: by ``claude setup-token``; it is the only credential passed through by default. ANTHROPIC_API_KEY
#: (pay-per-token API billing) is passed only when ``allow_paid=True``.
CLAUDE_ENV_KEEP = ("CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME")
CLAUDE_SUBSCRIPTION_SECRETS = ("CLAUDE_CODE_OAUTH_TOKEN",)
CLAUDE_PAID_ENV = ("ANTHROPIC_API_KEY",)

_SECRET_NAME = re.compile(r"(_KEY|_TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.IGNORECASE)
#: Always forced into child environments so project code never reaches a paid provider, and so neither
#: the session nor verification writes bytecode or pytest caches (the orchestrator monitors those dirs).
FORCED_ENV = {"LLM_PROVIDER": "mock", "ALLOW_PAID_API": "false", "PYTHONDONTWRITEBYTECODE": "1",
              "PYTEST_ADDOPTS": "-p no:cacheprovider"}


def is_secret_name(name: str) -> bool:
    """True for variable names that look like credentials (``*_KEY``, ``*_TOKEN``, ``*SECRET*`` ...)."""
    return bool(_SECRET_NAME.search(name)) or name.upper() in {"OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN"}


def scrubbed_env(source: dict | None = None, keep: Sequence[str] = (), keep_secrets: Sequence[str] = ()) -> dict:
    """Build a minimal child environment.

    Copies only ``BASE_ENV_ALLOWLIST`` + ``keep`` from ``source`` (default ``os.environ``), never a
    secret-looking name unless it is listed in ``keep_secrets``; then applies ``FORCED_ENV``.
    """
    src = dict(os.environ if source is None else source)
    env: dict[str, str] = {}
    for name in (*BASE_ENV_ALLOWLIST, *keep):
        if name in src and not is_secret_name(name):
            env[name] = src[name]
    for name in keep_secrets:
        if name in src:
            env[name] = src[name]
    env.update(FORCED_ENV)
    return env


# --------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------

_FENCE = re.compile(r"```(?:json)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def extract_json_object(text: str) -> dict | None:
    """Return the first JSON object found in ``text`` (plain, fenced ```json, or embedded), else None."""
    if not text:
        return None
    candidates = [text.strip()] + [m.group(1).strip() for m in _FENCE.finditer(text)]
    for c in candidates:
        try:
            obj = json.loads(c)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            return obj
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text[i:])
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


# --------------------------------------------------------------------------------------------------
# Mock adapter
# --------------------------------------------------------------------------------------------------

class MockAdapter:
    """Deterministic adapter for tests.

    ``responses`` is either a list of ``SessionResult`` returned in order (``AdapterError`` once exhausted)
    or a callable ``task -> SessionResult``. ``on_run(task)`` is called before the result is produced and
    may write files into ``task.workdir`` to simulate an implementation agent's edits. Every received task
    is recorded in ``.tasks``.
    """

    def __init__(self, responses: Sequence[SessionResult] | Callable[[SessionTask], SessionResult],
                 on_run: Callable[[SessionTask], None] | None = None):
        self._fn = responses if callable(responses) else None
        self._queue = None if callable(responses) else list(responses)
        self.on_run = on_run
        self.tasks: list[SessionTask] = []

    def verify(self) -> dict:
        return {"version": "mock", "headless": True, "flags": {}}

    def run(self, task: SessionTask) -> SessionResult:
        self.tasks.append(task)
        if self.on_run is not None:
            self.on_run(task)
        if self._fn is not None:
            return self._fn(task)
        if not self._queue:
            raise AdapterError(f"MockAdapter has no scripted result left for {task.ticket_id}")
        return self._queue.pop(0)


# --------------------------------------------------------------------------------------------------
# Claude Code adapter
# --------------------------------------------------------------------------------------------------

#: Flags that must appear in the installed help text. Each entry: canonical name -> accepted spellings.
REQUIRED_FLAGS: dict[str, tuple[str, ...]] = {
    "--print": ("--print",),
    "--output-format": ("--output-format",),
    "--model": ("--model",),
    "--tools": ("--tools",),
    "--allowedTools": ("--allowedTools", "--allowed-tools"),
    "--disallowedTools": ("--disallowedTools", "--disallowed-tools"),
    "--permission-mode": ("--permission-mode",),
    "--restricted": ("--restricted",),
    "--strict-mcp-config": ("--strict-mcp-config",),
}
#: Used only when the installed help lists them.
OPTIONAL_FLAGS: dict[str, tuple[str, ...]] = {
    "--max-turns": ("--max-turns",),
    "--no-session-persistence": ("--no-session-persistence",),
    "--max-budget-usd": ("--max-budget-usd",),
}

READ_ONLY_TOOLS = ("Read", "Grep", "Glob")
WRITE_TOOLS = ("Read", "Grep", "Glob", "Edit", "Write")
#: Explicitly denied for every session (code execution, network, notebooks, sub-agents).
DENIED_TOOLS = ("Bash", "WebFetch", "WebSearch", "NotebookEdit", "Task", "Agent")
DENIED_TOOLS_READ_ONLY = DENIED_TOOLS + ("Edit", "Write", "MultiEdit")

#: Repo-relative globs no session may read or write (credentials, owner-controlled files, the interpreter
#: environment ``.venv``). ``.devstate/`` is the security agent's local run data; orchestrator state lives
#: outside the checkout. Best effort: the OS sandbox (devtools.sandbox) is the enforcing layer.
PROTECTED_GLOBS = (".env", ".env.*", "**/.env", "**/.env.*", "**/*.env", "**/*.pem", "**/*.key",
                   "project/tickets/**", ".git/**", ".venv/**", ".devstate/**")
#: File tools used in the best-effort deny rules. Read rules also cover Grep/Glob (best effort, per Claude Code).
RULE_TOOLS_READ = ("Read",)
RULE_TOOLS_WRITE = ("Edit", "Write")
#: Characters allowed in a path that is turned into a permission rule. Rule lists are comma/space separated
#: and use gitignore-style globs, so commas, spaces, parentheses and other glob characters are refused.
_RULE_PATH = re.compile(r"^[A-Za-z0-9._@+/-]+$")

PERMISSION_MODE = "dontAsk"
VERIFY_TIMEOUT_S = 20


def _flag_present(help_text: str, spellings: Sequence[str]) -> bool:
    """True if a spelling is *defined* in the options list (start of a line, possibly after aliases such as
    ``-p, --print``); mentions inside other flags' descriptions ("only works with --print") do not count."""
    for s in spellings:
        pattern = r"^[ \t]*(?:-{1,2}[\w-]+,[ \t]*)*" + re.escape(s) + r"(?![\w-])"
        if re.search(pattern, help_text, re.MULTILINE):
            return True
    return False


def _rule_path(path: str, *, glob_ok: bool = False) -> str:
    """``./``-prefixed rule specifier for a repo-relative path; ``AdapterError`` if it cannot be expressed."""
    p = str(path)
    while p.startswith("./"):
        p = p[2:]
    plain = p.replace("**", "").replace("*", "") if glob_ok else p
    if (not p or p.startswith("/") or ".." in p.split("/") or not _RULE_PATH.match(plain or "x")
            or (not glob_ok and "*" in p)):
        raise AdapterError(f"path {path!r} cannot be expressed as a Claude Code permission rule")
    if p.endswith("/"):
        p += "**"
    return f"./{p}"


def protected_rules(extra_deny_read: Sequence[str] = ()) -> list[str]:
    """Deny rules for ``PROTECTED_GLOBS`` (Read/Edit/Write) plus ``Read`` rules for ``extra_deny_read``."""
    rules = [f"{tool}({_rule_path(g, glob_ok=True)})" for g in PROTECTED_GLOBS
             for tool in (*RULE_TOOLS_READ, *RULE_TOOLS_WRITE)]
    rules += [f"Read({_rule_path(g, glob_ok=True)})" for g in extra_deny_read]
    return list(dict.fromkeys(rules))


class ClaudeCodeAdapter:
    def __init__(self, binary: str = "claude", model: str | None = None, allow_paid: bool = False,
                 runner: Callable = subprocess.run, allowed_models: Sequence[str] = (),
                 env_source: dict | None = None, max_budget_usd: float | None = None):
        if max_budget_usd is not None:
            max_budget_usd = float(max_budget_usd)
            if not (max_budget_usd > 0 and max_budget_usd < float("inf")):
                raise AdapterError("max_budget_usd must be a positive finite number")
        self.binary = binary
        self.model = model
        self.allow_paid = allow_paid
        #: Hard per-session budget passed as --max-budget-usd (only with allow_paid=True).
        self.max_budget_usd = max_budget_usd
        self.runner = runner
        #: Models the owner explicitly allowed for runs while allow_paid is False.
        self.allowed_models = tuple(allowed_models)
        self._env_source = env_source
        self._verified: dict | None = None
        self.last_argv: list[str] | None = None

    # ---- verification -------------------------------------------------------------------------
    def _run_help(self, args: list[str]) -> str:
        try:
            cp = self.runner([self.binary, *args], capture_output=True, text=True, timeout=VERIFY_TIMEOUT_S,
                             env=scrubbed_env(self._env_source), check=False)
        except FileNotFoundError as e:
            raise AdapterError(f"Claude Code binary not found: {self.binary}") from e
        except subprocess.TimeoutExpired as e:
            raise AdapterError(f"`{self.binary} {' '.join(args)}` timed out") from e
        if cp.returncode != 0:
            raise AdapterError(f"`{self.binary} {' '.join(args)}` exited {cp.returncode}")
        return _decode(cp.stdout) + _decode(cp.stderr)

    def verify(self) -> dict:
        version_text = self._run_help(["--version"]).strip()
        m = re.search(r"\d+\.\d+\.\d+", version_text)
        if not m:
            raise AdapterError(f"could not parse Claude Code version from {version_text[:200]!r}")
        help_text = self._run_help(["--help"])
        flags = {name: _flag_present(help_text, sp) for name, sp in REQUIRED_FLAGS.items()}
        flags.update({name: _flag_present(help_text, sp) for name, sp in OPTIONAL_FLAGS.items()})
        headless = flags["--print"]
        result = {"version": m.group(0), "version_text": version_text, "headless": headless, "flags": flags,
                  "json_output": bool(re.search(r'"json"', help_text)),
                  "permission_mode_supported": PERMISSION_MODE in help_text}
        if not headless:
            raise AdapterError("installed Claude Code does not document -p/--print (headless mode)")
        missing = [n for n in REQUIRED_FLAGS if not flags[n]]
        if missing:
            raise AdapterError(f"installed Claude Code {m.group(0)} lacks required flags: {', '.join(missing)}")
        if not result["json_output"]:
            raise AdapterError("installed Claude Code does not document the json output format")
        if not result["permission_mode_supported"]:
            raise AdapterError(f"installed Claude Code does not document permission mode {PERMISSION_MODE!r}")
        return result

    def _ensure_verified(self) -> dict:
        if self._verified is None:
            self._verified = self.verify()
        return self._verified

    # ---- argv ---------------------------------------------------------------------------------
    def _resolve_model(self, task: SessionTask) -> str:
        model = task.model or self.model
        if not model:
            raise AdapterError("no model configured: pass SessionTask.model or ClaudeCodeAdapter(model=...)")
        return model

    @staticmethod
    def compose_prompt(task: SessionTask) -> str:
        """Prompt sent on stdin: scope instructions (advisory) + the task prompt."""
        if task.read_only:
            scope = ("You are in READ-ONLY mode. Do not create, modify or delete any file. "
                     "Report your findings in your final answer only.")
        elif task.allowed_paths:
            scope = ("You may modify ONLY these paths (relative to the working directory):\n"
                     + "\n".join(f"- {p}" for p in task.allowed_paths)
                     + "\nDo not touch any other file. Changes outside these paths will be rejected.")
        else:
            scope = "No paths are approved for modification. Do not create, modify or delete any file."
        return f"[Ticket {task.ticket_id}]\n{scope}\n\n{task.prompt}"

    def build_argv(self, task: SessionTask) -> list[str]:
        flags = self._ensure_verified()["flags"]
        model = self._resolve_model(task)
        tools = READ_ONLY_TOOLS if task.read_only else WRITE_TOOLS
        denied = list(DENIED_TOOLS_READ_ONLY if task.read_only else DENIED_TOOLS)
        denied += protected_rules(task.deny_read_paths)
        # Plain tool names only: `claude --help` (2.1.345/2.1.346) documents the rule syntax with a Bash example
        # ("Bash(git *) Edit") but not path semantics for Edit/Write, so path-scoped allow rules are NOT used.
        # Allowed paths are enforced after the session by the orchestrator's snapshot/path checks.
        allowed = list(tools)
        # Comma-joined single values with "=" so the variadic options cannot swallow other arguments; the
        # prompt itself goes to stdin (not argv), so it is neither parsed as options nor visible in `ps`.
        argv = [
            self.binary, "-p",
            f"--model={model}",
            "--output-format=json",
            f"--tools={','.join(tools)}",
            f"--allowedTools={','.join(allowed)}",
            f"--disallowedTools={','.join(denied)}",
            f"--permission-mode={PERMISSION_MODE}",
            "--strict-mcp-config",  # no --mcp-config given => no MCP servers
            "--restricted",
        ]
        if flags.get("--max-turns"):
            argv.append(f"--max-turns={int(task.max_turns)}")
        if flags.get("--no-session-persistence"):
            argv.append("--no-session-persistence")
        caps = [c for c in (self.max_budget_usd, task.max_budget_usd) if c is not None]
        if self.allow_paid:
            budget = min(caps) if caps else None
            if budget is None or not budget > 0:
                raise AdapterError("allow_paid=True requires a positive max_budget_usd (adapter or task)")
            if not flags.get("--max-budget-usd"):
                raise AdapterError("max_budget_usd is set but the installed Claude Code does not document "
                                   "--max-budget-usd; refusing to run without the budget cap")
            argv.append("--max-budget-usd=" + f"{budget:.6f}".rstrip("0").rstrip("."))
        return argv

    def child_env(self) -> dict:
        """Scrubbed env for the session: base allow-list + CLAUDE_ENV_KEEP + the subscription token;
        ANTHROPIC_API_KEY only with allow_paid=True; OPENAI_API_KEY and other secrets never."""
        keep_secrets = list(CLAUDE_SUBSCRIPTION_SECRETS)
        if self.allow_paid:
            keep_secrets += list(CLAUDE_PAID_ENV)
        return scrubbed_env(self._env_source, keep=CLAUDE_ENV_KEEP, keep_secrets=keep_secrets)

    # ---- run ----------------------------------------------------------------------------------
    def run(self, task: SessionTask) -> SessionResult:
        try:
            verified = self._ensure_verified()
            model = self._resolve_model(task)
            argv = self.build_argv(task)
        except AdapterError as e:
            return SessionResult(ok=False, output_text="", error=str(e))
        if not self.allow_paid and model not in self.allowed_models:
            return SessionResult(ok=False, output_text="", error=(
                f"model {model!r} is not explicitly allowed while allow_paid=False; refusing to start a session"))
        self.last_argv = argv
        prompt = self.compose_prompt(task)
        limits = {"max_turns_enforced": bool(verified["flags"].get("--max-turns")), "timeout_s": task.timeout_s,
                  "budget_enforced": any(a.startswith("--max-budget-usd=") for a in argv)}
        try:
            cp = self.runner(wrap(argv, task.sandbox_profile), input=prompt, capture_output=True, text=True,
                             cwd=str(task.workdir),
                             timeout=task.timeout_s, env=self.child_env(), check=False)
        except subprocess.TimeoutExpired as e:
            return SessionResult(ok=False, output_text=_decode(e.stdout)[-4000:], usage=limits, interrupted=True,
                                 error=f"session exceeded timeout of {task.timeout_s}s")
        except KeyboardInterrupt:
            # subprocess.run kills the child before re-raising; we convert to an interrupted result.
            return SessionResult(ok=False, output_text="", usage=limits, interrupted=True,
                                 error="interrupted by user (KeyboardInterrupt)")
        except OSError as e:
            return SessionResult(ok=False, output_text="", usage=limits, error=f"could not start session: {e}")
        return self.parse_output(_decode(cp.stdout), cp.returncode, _decode(cp.stderr), limits)

    def parse_output(self, stdout: str, returncode: int, stderr: str = "", limits: dict | None = None) -> SessionResult:
        usage = dict(limits or {})
        payload = _find_result_payload(stdout)
        if payload is None:
            return SessionResult(ok=False, output_text=stdout[-4000:], usage=usage,
                                 error=f"no JSON result in output (exit {returncode}): {stderr[-500:]}".strip())
        text = payload.get("result") if isinstance(payload.get("result"), str) else ""
        u = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        for key in ("input_tokens", "output_tokens"):
            if isinstance(u.get(key), int):
                usage[key] = u[key]
        for key in ("num_turns", "duration_ms"):
            if isinstance(payload.get(key), (int, float)):
                usage[key] = payload[key]
        cost = payload.get("total_cost_usd")
        cost = float(cost) if isinstance(cost, (int, float)) and not isinstance(cost, bool) else None
        structured = payload.get("structured_output") if isinstance(payload.get("structured_output"), dict) else None
        if structured is None:
            structured = extract_json_object(text)
        ok, error = True, None
        if payload.get("is_error") is True or returncode != 0:
            ok, error = False, f"session reported an error (subtype={payload.get('subtype')!r}, exit={returncode})"
        if not self.allow_paid:
            if cost is None:
                ok, error = False, "session did not report total_cost_usd; cannot confirm zero cost (allow_paid=False)"
            elif cost != 0:
                ok, error = False, f"session reported cost USD {cost} while allow_paid=False"
        return SessionResult(ok=ok, output_text=text, structured=structured, usage=usage, error=error, cost_usd=cost)


def _find_result_payload(stdout: str) -> dict | None:
    """Accept a single JSON object, a JSON array of messages, or JSON lines; return the ``result`` message."""
    stdout = stdout.strip()
    if not stdout:
        return None
    docs = []
    try:
        docs.append(json.loads(stdout))
    except ValueError:
        for line in stdout.splitlines():
            try:
                docs.append(json.loads(line))
            except ValueError:
                continue
    msgs: list = []
    for d in docs:
        msgs.extend(d if isinstance(d, list) else [d])
    results = [m for m in msgs if isinstance(m, dict) and m.get("type") == "result"]
    if results:
        return results[-1]
    dicts = [m for m in msgs if isinstance(m, dict) and "result" in m]
    return dicts[-1] if dicts else None
