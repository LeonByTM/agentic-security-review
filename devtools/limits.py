"""Session limits, generated session reports and the optional notification interface (DEV-009).

Design rules
- Limits are fixed when a session starts (``SessionLimits.from_env``) and stored in the orchestrator state.
  A running or resumed session always uses the stored limits; changing the environment mid-session, or
  anything an AI session outputs, has no effect. ``SessionLimits`` is frozen. Hard ceilings (100 iterations,
  24 h, 10 attempts/ticket, USD 50) apply to the environment and to recorded state on resume
  (``from_dict_clamped``); the orchestrator also compares resumed limits with a once-written start record.
- ``session_report`` is generated only from recorded orchestrator state. Free text that originates from an
  agent (reviewer findings, session errors, test output) appears only as quoted, truncated and labelled
  fields.
- Notifications are disabled by default. They are sent only if ``DEVTOOLS_NOTIFICATIONS=enabled`` AND the
  owner created the flag file ``notifications.enabled`` next to the protected approval store (outside the
  repository). Payloads contain counts, ticket ids and status words only. No network sender exists.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from .tickets import ROOT

# Course defaults (docs/AUTONOMOUS_DEVELOPMENT.md): 12 iterations, 8 h, 3 attempts/ticket, USD 0.
DEFAULT_MAX_ITERATIONS = 12
DEFAULT_MAX_HOURS = 8.0
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_PAID_BUDGET_USD = 0.0
# Hard ceilings: even the owner's environment cannot configure beyond these.
CEILING_ITERATIONS = 100
CEILING_HOURS = 24.0
CEILING_ATTEMPTS = 10
CEILING_PAID_BUDGET_USD = 50.0

ENV_KEYS = {
    "max_iterations": "DEVTOOLS_MAX_ITERATIONS",
    "max_hours": "DEVTOOLS_MAX_HOURS",
    "max_attempts_per_ticket": "DEVTOOLS_MAX_ATTEMPTS",
    "paid_budget_usd": "DEVTOOLS_PAID_BUDGET_USD",
}
TICKET_ID_RE = re.compile(r"^[A-Z]{2,10}-\d{1,5}$")
SESSION_ID_RE = re.compile(r"^[0-9A-Za-z_-]{1,64}$")


class LimitsError(ValueError):
    pass


@dataclass(frozen=True)
class SessionLimits:
    max_iterations: int = DEFAULT_MAX_ITERATIONS
    max_hours: float = DEFAULT_MAX_HOURS
    max_attempts_per_ticket: int = DEFAULT_MAX_ATTEMPTS
    paid_budget_usd: float = DEFAULT_PAID_BUDGET_USD

    def __post_init__(self) -> None:
        if not (isinstance(self.max_iterations, int) and 1 <= self.max_iterations <= CEILING_ITERATIONS):
            raise LimitsError(f"max_iterations must be an int in 1..{CEILING_ITERATIONS}")
        if not (0 < float(self.max_hours) <= CEILING_HOURS):
            raise LimitsError(f"max_hours must be in (0, {CEILING_HOURS}]")
        if not (isinstance(self.max_attempts_per_ticket, int) and 1 <= self.max_attempts_per_ticket <= CEILING_ATTEMPTS):
            raise LimitsError(f"max_attempts_per_ticket must be an int in 1..{CEILING_ATTEMPTS}")
        if not 0 <= float(self.paid_budget_usd) <= CEILING_PAID_BUDGET_USD:  # also rejects NaN
            raise LimitsError(f"paid_budget_usd must be in [0, {CEILING_PAID_BUDGET_USD}]")

    @classmethod
    def from_env(cls, env: dict | None = None) -> "SessionLimits":
        """Read limits once, at session start. Unset variables keep the course defaults."""
        env = os.environ if env is None else env
        kw: dict = {}
        for name, key in ENV_KEYS.items():
            raw = env.get(key)
            if raw is None or str(raw).strip() == "":
                continue
            try:
                kw[name] = int(raw) if name in ("max_iterations", "max_attempts_per_ticket") else float(raw)
            except ValueError as exc:
                raise LimitsError(f"{key} is not a number") from exc
        return cls(**kw)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "SessionLimits":
        return cls(int(d["max_iterations"]), float(d["max_hours"]), int(d["max_attempts_per_ticket"]),
                   float(d["paid_budget_usd"]))

    @classmethod
    def from_dict_clamped(cls, d: dict) -> "SessionLimits":
        """Like ``from_dict`` but every value is clamped into its allowed range (used on resume).

        Recorded state is re-validated against the hard ceilings, so an edited state file can never
        resume with limits beyond them. Missing, non-numeric or NaN values raise ``LimitsError``.
        """
        try:
            it, hours = int(d["max_iterations"]), float(d["max_hours"])
            att, usd = int(d["max_attempts_per_ticket"]), float(d["paid_budget_usd"])
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise LimitsError(f"recorded limits are invalid ({type(exc).__name__})") from None
        if hours != hours or usd != usd:
            raise LimitsError("recorded limits are invalid (NaN)")
        return cls(max(1, min(it, CEILING_ITERATIONS)), max(1 / 3600, min(hours, CEILING_HOURS)),
                   max(1, min(att, CEILING_ATTEMPTS)), max(0.0, min(usd, CEILING_PAID_BUDGET_USD)))


@dataclass
class LimitTracker:
    """Counts iterations, active time, cost and per-ticket attempts against fixed limits."""

    limits: SessionLimits
    clock: Callable[[], float] = time.time
    iterations: int = 0
    cost_usd: float = 0.0
    elapsed_before_s: float = 0.0
    attempts: dict[str, int] = field(default_factory=dict)
    _run_started: float = field(default=0.0, init=False)

    def __post_init__(self) -> None:
        self._run_started = self.clock()

    @property
    def elapsed_s(self) -> float:
        return self.elapsed_before_s + max(0.0, self.clock() - self._run_started)

    def record_iteration(self) -> None:
        self.iterations += 1

    def record_cost(self, usd: float | None) -> None:
        if usd:
            self.cost_usd += max(0.0, float(usd))

    def record_attempt(self, ticket_id: str) -> int:
        self.attempts[ticket_id] = self.attempts.get(ticket_id, 0) + 1
        return self.attempts[ticket_id]

    def attempts_exhausted(self, ticket_id: str) -> bool:
        return self.attempts.get(ticket_id, 0) >= self.limits.max_attempts_per_ticket

    def time_exceeded(self) -> str | None:
        """Time limit only (also checked mid-attempt: after each adapter call and after verification)."""
        lim = self.limits
        if self.elapsed_s >= lim.max_hours * 3600:
            return f"time limit reached ({self.elapsed_s / 3600:.2f} h of {lim.max_hours} h)"
        return None

    def exceeded(self) -> str | None:
        lim = self.limits
        if self.iterations >= lim.max_iterations:
            return f"iteration limit reached ({self.iterations}/{lim.max_iterations})"
        reason = self.time_exceeded()
        if reason:
            return reason
        if self.cost_usd > lim.paid_budget_usd:
            return f"paid budget exceeded (USD {self.cost_usd:.4f} > {lim.paid_budget_usd:.2f})"
        return None


# --------------------------------------------------------------------------- reports

def _q(value, n: int = 200) -> str:
    """Quote untrusted text: one line, truncated, inside an inline code span (no Markdown/HTML injection)."""
    s = "" if value is None else str(value)
    s = " ".join(s.split())
    if len(s) > n:
        s = s[:n] + "...[truncated]"
    s = s.replace("`", "'")
    return f"`{s}`" if s else "`(empty)`"


def _ident(value) -> str:
    s = str(value)
    return s if TICKET_ID_RE.match(s) else _q(s, 40)


def _num(value, default=0):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def session_report(state: dict) -> str:
    """Markdown report derived only from recorded orchestrator state."""
    lim = state.get("limits") or {}
    tickets = state.get("tickets") or {}
    lines = [
        f"# Session report {_q(state.get('session_id'), 64)}",
        "",
        "_Generated programmatically from the orchestrator state (`<state dir>/orchestrator/state.json`). Text in `code spans` labelled "
        "\"agent text\" or \"output\" is quoted untrusted data, truncated._",
        "",
        "## Summary",
        f"- status: {_q(state.get('status'), 30)}",
        f"- stop reason: {_q(state.get('stop_reason'), 120)}",
        f"- started: {_q(state.get('started_at_iso'), 40)}; last update: {_q(state.get('updated_at'), 40)}",
        f"- iterations: {_num(state.get('iterations'))} / {_num(lim.get('max_iterations'))}",
        f"- active time: {_num(state.get('elapsed_s')) / 3600:.2f} h / {_num(lim.get('max_hours'))} h",
        f"- cost so far: USD {_num(state.get('cost_usd')):.4f} (paid budget USD {_num(lim.get('paid_budget_usd')):.2f})",
        f"- attempts per ticket limit: {_num(lim.get('max_attempts_per_ticket'))}",
        f"- tickets processed: {len(tickets)}",
    ]
    usage = state.get("usage") or {}
    if usage:
        lines.append("- usage: " + ", ".join(f"{_q(k, 40)}={_num(v)}" for k, v in sorted(usage.items())))
    git = state.get("git") or {}
    if git:
        lines.append(f"- git: repo={bool(git.get('is_repo'))}, branch={_q(git.get('branch'), 60)}, "
                     f"head={_q(git.get('head'), 40)}, dirty files at start={_num(git.get('dirty_count'))}")
    sb = state.get("sandbox") or {}
    lines.append(f"- sandbox: {_q(sb.get('mode') or 'not recorded', 30)}"
                 + (" (UNSANDBOXED: verification and sessions ran with full user rights)"
                    if sb.get("mode") == "unsandboxed" else ""))
    hold = state.get("security_hold")
    if hold:
        lines.append(f"- SECURITY HOLD: ticket {_ident(hold.get('ticket'))}, {_q(hold.get('detail'), 200)}")
    between = state.get("changed_since_last_session")
    if isinstance(between, dict) and (between.get("files") or between.get("note")):
        files = [str(f) for f in between.get("files") or []][:20]
        lines.append(f"- files changed since the previous session ended (informational; owner or lingering "
                     f"process): {_num(between.get('count'), len(files))} - {_q(', '.join(files) or between.get('note'), 400)}")
    outcomes: dict[str, list[str]] = {}
    for tid, rec in sorted(tickets.items()):
        outcomes.setdefault(str(rec.get("outcome") or "in_progress"), []).append(_ident(tid))
    lines += ["", "## Outcomes"]
    lines += [f"- {_q(k, 30)}: {', '.join(v)}" for k, v in sorted(outcomes.items())] or ["- none"]
    lines += ["", "## Tickets"]
    if not tickets:
        lines.append("No tickets were processed.")
    for tid, rec in sorted(tickets.items()):
        lines += ["", f"### {_ident(tid)}", f"- outcome: {_q(rec.get('outcome') or 'in_progress', 30)}",
                  f"- attempts: {len(rec.get('attempts') or [])}"]
        for reason in (rec.get("blocking_reasons") or [])[:10]:
            lines.append(f"- blocking reason (recorded): {_q(reason)}")
        cp = rec.get("checkpoint")
        if cp:
            lines.append(f"- checkpoint: committed={bool(cp.get('committed'))}, "
                         f"commit={_q(cp.get('commit_hash'), 40)}, reason={_q(cp.get('reason'), 120)}")
        for att in rec.get("attempts") or []:
            lines.append(f"- attempt {_num(att.get('n'))}: result={_q(att.get('result') or 'pending', 30)}, "
                         f"session ok={att.get('session_ok')}")
            if att.get("session_error"):
                lines.append(f"  - session error (agent/adapter text): {_q(att['session_error'])}")
            files = att.get("changed_files") or []
            lines.append(f"  - changed files ({len(files)}): " + (", ".join(_q(f, 80) for f in files[:20]) or "none"))
            if att.get("path_violations"):
                lines.append("  - path violations: " + ", ".join(_q(f, 80) for f in att["path_violations"][:20]))
            ver = att.get("verification")
            if ver:
                lines.append(f"  - tests: passed={bool(ver.get('passed'))}; commands: "
                             + (", ".join(_q(" ".join(map(str, c)), 120) for c in ver.get("commands") or []) or "none"))
                for out in (ver.get("outputs") or [])[:3]:
                    if isinstance(out, dict):
                        lines.append(f"    - exit={_q(out.get('exit_code'), 10)} timed_out={bool(out.get('timed_out'))} "
                                     f"output (truncated): {_q(out.get('output_tail'), 300)}")
                    else:
                        lines.append(f"    - output (truncated): {_q(out, 300)}")
            rev = att.get("review")
            if rev:
                lines.append(f"  - review verdict: approved={bool(rev.get('approved'))}, blocking={len(rev.get('blocking') or [])}, "
                             f"should_fix={len(rev.get('should_fix') or [])}, nits={_num(rev.get('nits'))}")
                for b in (rev.get("blocking") or [])[:5]:
                    lines.append(f"    - reviewer blocking (agent text): {_q(b)}")
                if rev.get("error"):
                    lines.append(f"    - review error (agent/adapter text): {_q(rev['error'])}")
            if att.get("usage") or att.get("cost_usd") is not None:
                lines.append(f"  - cost: USD {_num(att.get('cost_usd')):.4f}")
    lines += ["", "## Limits (fixed at session start)"]
    lines += [f"- {k}: {_num(v)}" for k, v in sorted(lim.items())] or ["- not recorded"]
    lines += ["", "## Events (last 30)"]
    for ev in (state.get("events") or [])[-30:]:
        lines.append(f"- {_q(ev.get('ts'), 30)} {_q(ev.get('type'), 40)} {_ident(ev['ticket']) if ev.get('ticket') else ''} "
                     f"{_q(ev.get('detail'), 160) if ev.get('detail') else ''}".rstrip())
    return "\n".join(lines) + "\n"


def write_report(state: dict, state_dir: Path) -> Path:
    sid = str(state.get("session_id") or "unknown")
    if not SESSION_ID_RE.match(sid):
        raise LimitsError("invalid session id")
    out = Path(state_dir) / "reports" / f"session-{sid}.md"
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(out.parent, 0o700)
    except OSError:
        pass
    tmp = out.with_name(out.name + ".tmp")
    fd = os.open(str(tmp), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(session_report(state))
    os.chmod(tmp, 0o600)
    os.replace(tmp, out)
    return out


# --------------------------------------------------------------------------- notifications

STATUS_WORDS = {"running", "paused", "stopped", "finished", "interrupted"}
STOP_KINDS = {"limit", "stop_flag", "pause_flag", "no_eligible_ticket", "error", "authorization",
              "security_violation"}
OUTCOME_WORDS = {"completed_candidate", "blocked", "aborted_limit", "authorization_lost"}


class Notifier(Protocol):
    def send(self, payload: dict) -> bool: ...


class NullNotifier:
    """Default: notifications disabled; sends nothing."""

    def send(self, payload: dict) -> bool:
        return False


class FileNotifier:
    """Test/local sender: appends one JSON line per notification to a local file."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def send(self, payload: dict) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as fh:
            fh.write(json.dumps(payload, sort_keys=True) + "\n")
        return True


class ConsoleNotifier:
    def __init__(self, stream=None):
        self.stream = stream or sys.stdout

    def send(self, payload: dict) -> bool:
        print("NOTIFICATION " + json.dumps(payload, sort_keys=True), file=self.stream)
        return True


def build_notification(state: dict) -> dict:
    """Counts, ticket ids and fixed status words only. Never source, diffs, prompts, outputs or env values."""
    by_outcome: dict[str, list[str]] = {w: [] for w in sorted(OUTCOME_WORDS)}
    in_progress = []
    for tid, rec in sorted((state.get("tickets") or {}).items()):
        if not TICKET_ID_RE.match(str(tid)):
            continue
        outcome = rec.get("outcome")
        if outcome in OUTCOME_WORDS:
            by_outcome[outcome].append(tid)
        else:
            in_progress.append(tid)
    status = state.get("status")
    kind = state.get("stop_kind")
    sid = str(state.get("session_id") or "")
    return {
        "type": "devtools.session",
        "session_id": sid if SESSION_ID_RE.match(sid) else None,
        "status": status if status in STATUS_WORDS else "unknown",
        "stop_kind": kind if kind in STOP_KINDS else None,
        "iterations": int(_num(state.get("iterations"))),
        "tickets": {**by_outcome, "in_progress": in_progress},
        "counts": {**{k: len(v) for k, v in by_outcome.items()}, "in_progress": len(in_progress)},
        "cost_usd": round(float(_num(state.get("cost_usd"))), 4),
    }


def notification_flag_path() -> Path | None:
    try:
        from .authorization import default_store_path

        return Path(default_store_path()).parent / "notifications.enabled"
    except Exception:  # module missing, or store path refused (e.g. inside the repo): stay disabled
        return None


def notifications_enabled(env: dict | None = None, flag_path: Path | None = None) -> bool:
    env = os.environ if env is None else env
    if env.get("DEVTOOLS_NOTIFICATIONS") != "enabled":
        return False
    flag = flag_path if flag_path is not None else notification_flag_path()
    if flag is None:
        return False
    flag = Path(flag).resolve()
    if flag.is_relative_to(ROOT.resolve()):  # the owner's flag must live outside the agent-writable checkout
        return False
    return flag.is_file()


def maybe_notify(state: dict, notifier: Notifier | None = None, env: dict | None = None,
                 flag_path: Path | None = None) -> bool:
    """Send a notification only when enabled by env AND the owner's flag file. Returns True if sent."""
    if not notifications_enabled(env, flag_path):
        return False
    return bool((notifier or NullNotifier()).send(build_notification(state)))
