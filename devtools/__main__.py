"""Developer CLI:  python -m devtools <command>

Read-only:    chapters, status, tickets, ticket, validate, dashboard, run --dry-run, monitor
Owner-only:   authorize <ID> [--days N] [--loopback], revoke <ID>, accept <ID>   (interactive TTY confirmation; DEV-003)
Orchestrator: run --adapter mock|claude [--model M] [--break-stale-lock] [--unsandboxed]   (DEV-006)
              pause, resume [--adapter ...] [--clear-hold], stop, report               (DEV-006/DEV-009)
Planned:      propose (prints a notice, changes nothing)

State lives in ``$DEVTOOLS_STATE_DIR`` (default ``~/.local/state/agentic-security-devtools/<repo hash>/``;
a directory inside the checkout is refused); the approval store in
``$DEVTOOLS_APPROVAL_STORE`` (default ``~/.config/agentic-security-devtools/approvals.json``).
``run --adapter mock`` uses an isolated ``<state>/mock`` directory and a mock that performs no
implementation (illustrative only), so it never affects real orchestrator state. Real runs use macOS
``sandbox-exec``; without it they are refused unless ``--unsandboxed`` is passed (recorded in the report).

Run it as ``python -B -m devtools ...`` (stronger: ``python -B -X pycache_prefix=$HOME/.cache/devtools-pyc -m
devtools ...``). Why: the CLI runs unsandboxed with your rights from the checkout agents edit. ``-B`` keeps
your own runs from writing ``.pyc`` files into the checkout; a ``pycache_prefix`` also stops Python from
READING ``__pycache__`` there, so a planted unchecked-hash ``.pyc`` is ignored. Neither stops a repository-root
module that shadows the standard library (``argparse.py``): the sandbox denies writing those, and a
best-effort start-up check (:mod:`devtools.startup_check`) refuses to run if one exists - but modules that
Python and ``runpy`` import before ``devtools`` (``warnings``, ``contextlib``, ...) would already have run.
The orchestrator cannot modify ``devtools/`` itself (the sandbox denies it and a change halts the session),
so tickets that change ``devtools/`` (chapter 02) are not runnable through it, by design.
"""

# No ``from __future__`` import here: it would import a module before the start-up check below.
from . import startup_check

if __name__ == "__main__":
    startup_check.enforce()  # best effort: refuses stdlib-shadowing root modules / unchecked-hash .pyc
    # The checkout root must not shadow stdlib or site-packages for anything imported from here on.
    startup_check.drop_checkout_from_sys_path()

import argparse  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402

from . import dashboard  # noqa: E402
from .tickets import (TICKETS_DIR, blocked_tickets, eligible_for_execution, load_chapters, load_tickets,  # noqa: E402
                      progress, ready_tickets, remaining_tickets, validate)

PLANNED = {
    "propose": "DEV-007 (AI may propose tickets; never authorize them)",
}


def _row(t: dict) -> str:
    return (f"{t['id']:<9} {t['workflow_status']:<12} ver={t['verification']['status']:<10} "
            f"auth={t['authorization']['state']:<10} {t['priority']:<8} {t['title']}")


def _state_dir(mock: bool):
    from .orchestrator import state_root

    root = state_root()
    return root / "mock" if mock else root


def _store():
    from .authorization import ApprovalStore

    return ApprovalStore()  # honours $DEVTOOLS_APPROVAL_STORE; refuses a path inside the checkout


def _owner_action(cmd: str, a, tickets: list[dict]) -> int:
    from . import authorization

    try:
        store = _store()
        if cmd == "authorize":
            msg = authorization.cli_authorize(a.id, tickets=tickets, store=store, days=a.days, loopback=a.loopback)
        elif cmd == "revoke":
            msg = authorization.cli_revoke(a.id, tickets=tickets, store=store, reason=a.reason)
        else:
            msg = authorization.cli_accept(a.id, tickets=tickets, store=store, tickets_dir=TICKETS_DIR)
    except authorization.AuthorizationError as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(msg)
    return 0


def _make_adapter(a):
    if a.adapter == "mock":
        from .adapter import MockAdapter, SessionResult

        return MockAdapter(lambda task: SessionResult(
            ok=False, output_text="", error="mock adapter: no implementation performed (illustrative only)"))
    from .adapter import ClaudeCodeAdapter

    adapter = ClaudeCodeAdapter(model=a.model, allow_paid=False, allowed_models=(a.model,))
    adapter.verify()  # local `claude --version/--help` only; refuses if headless flags are missing
    return adapter


def _execute(a) -> int:
    """Run or resume a session. Requires an explicit adapter; claude additionally an explicit model."""
    from .adapter import AdapterError
    from .authorization import AuthorizationError
    from .limits import LimitsError
    from .orchestrator import OrchestratorError, run_session

    if not a.adapter:
        print("REFUSED: execution requires --adapter mock|claude (use --dry-run to preview).")
        return 2
    if a.adapter == "claude" and not a.model:
        print("REFUSED: --adapter claude requires an explicit --model.")
        return 2
    try:
        adapter = _make_adapter(a)
        store = _store()
        state_dir = _state_dir(a.adapter == "mock")
        if a.adapter == "mock":
            print(f"MOCK adapter: illustrative only, no implementation; isolated state in {state_dir}")
        st = run_session(adapter=adapter, store=store, state_dir=state_dir, break_stale_lock=a.break_stale_lock,
                         unsandboxed=a.unsandboxed, log=lambda m: print("  " + m))
    except (OrchestratorError, AdapterError, AuthorizationError, LimitsError) as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(f"session {st['session_id']}: {st['status']} ({st.get('stop_reason')})")
    print(f"report: {state_dir / 'reports' / ('session-' + st['session_id'] + '.md')}")
    return 0


def _add_exec_args(sp) -> None:
    sp.add_argument("--adapter", choices=["mock", "claude"])
    sp.add_argument("--model")
    sp.add_argument("--break-stale-lock", action="store_true")
    sp.add_argument("--unsandboxed", action="store_true",
                    help="allow a real run without sandbox-exec (full user rights; recorded in state/report)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(
        prog="devtools",
        epilog="Recommended: python -B -m devtools ... (or add -X pycache_prefix=$HOME/.cache/devtools-pyc). The CLI "
               "runs unsandboxed from the checkout agents edit: -B writes no bytecode there, and a pycache prefix "
               "also ignores __pycache__ files planted there. Root modules shadowing the stdlib are refused by a "
               "best-effort start-up check; the sandbox is the real protection.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("chapters")
    s = sub.add_parser("status")
    s.add_argument("--chapter")
    t = sub.add_parser("tickets")
    g = t.add_mutually_exclusive_group()
    g.add_argument("--remaining", action="store_true")
    g.add_argument("--ready", action="store_true")
    g.add_argument("--blocked", action="store_true")
    one = sub.add_parser("ticket")
    one.add_argument("id")
    sub.add_parser("validate")
    d = sub.add_parser("dashboard")
    d.add_argument("--serve", action="store_true")
    d.add_argument("--port", type=int, default=8765)
    r = sub.add_parser("run")
    r.add_argument("--dry-run", action="store_true")
    _add_exec_args(r)
    au = sub.add_parser("authorize")
    au.add_argument("id")
    au.add_argument("--days", type=int, default=7)
    au.add_argument("--loopback", action="store_true",
                    help="allow the ticket's verification commands to use localhost (local test servers)")
    rv = sub.add_parser("revoke")
    rv.add_argument("id")
    rv.add_argument("--reason", default="")
    ac = sub.add_parser("accept")
    ac.add_argument("id")
    sub.add_parser("pause")
    sub.add_parser("stop")
    rs = sub.add_parser("resume")
    _add_exec_args(rs)
    rs.add_argument("--clear-hold", action="store_true",
                    help="owner: clear the security hold after inspecting the owner-controlled changes")
    for name in ("monitor", "report"):
        sp = sub.add_parser(name)
        sp.add_argument("--mock", action="store_true", help="use the isolated mock-session state")
    for name in PLANNED:
        sp = sub.add_parser(name)
        sp.add_argument("args", nargs="*")
        sp.add_argument("--chapter")
    a = p.parse_args(argv)

    tickets = load_tickets()
    chapters = load_chapters()
    if a.cmd == "chapters":
        by_id = {x["id"]: x for x in tickets}
        for c in chapters["chapters"]:
            ts = [by_id[i] for i in c["tickets"] if i in by_id]
            done = sum(1 for x in ts if x["workflow_status"] in ("completed", "accepted"))
            print(f"{c['id']}  {c['title']:<52} {c['scope']:<22} {done}/{len(ts)} verified complete")
        return 0
    if a.cmd == "status":
        ts = [x for x in tickets if not a.chapter or x["chapter"] == a.chapter.zfill(2)]
        print(json.dumps(progress(ts), indent=2))
        return 0
    if a.cmd == "tickets":
        ts = ready_tickets(tickets) if a.ready else blocked_tickets(tickets) if a.blocked else \
            remaining_tickets(tickets) if a.remaining else tickets
        for x in ts:
            print(_row(x))
        print(f"({len(ts)} tickets)")
        return 0
    if a.cmd == "ticket":
        match = [x for x in tickets if x["id"] == a.id.upper()]
        if not match:
            print(f"unknown ticket {a.id}")
            return 1
        print(json.dumps({k: v for k, v in match[0].items() if not k.startswith("_")}, indent=2))
        return 0
    if a.cmd == "validate":
        rep = validate(tickets, chapters)
        for e in rep.errors:
            print("ERROR  ", e)
        for w in rep.warnings:
            print("WARNING", w)
        print(f"{len(tickets)} tickets, {len(rep.errors)} errors, {len(rep.warnings)} warnings")
        return 0 if rep.ok else 1
    if a.cmd == "dashboard":
        if a.serve:
            dashboard.serve(a.port)
        else:
            print(f"wrote {dashboard.write()}")
        return 0
    if a.cmd == "run":
        if not a.dry_run:
            return _execute(a)
        eligible, reasons = eligible_for_execution(tickets)
        print("DRY RUN — no model calls, writes, commits or authorization changes.")
        print("Eligible:", ", ".join(x["id"] for x in eligible) or "none",
              "  [ticket-JSON view (not authoritative; the approval store decides)]")
        for tid, why in reasons[:50]:
            print(f"  not eligible {tid}: {why}")
        try:
            from .orchestrator import plan_session

            plan = plan_session(store=_store(), state_dir=_state_dir(False))
        except Exception as exc:  # the legacy preview above stays usable without the store
            print(f"Orchestrator explanation unavailable: {type(exc).__name__}: {exc}")
            return 0
        print("Orchestrator selection (protected approval store decides; ticket JSON alone is not sufficient):")
        print(f"  selected: {plan['selected'] or 'none'}  (lock: {plan['lock']}; flag: {plan['flag'] or 'none'}; "
              f"sandbox: {plan['sandbox']})")
        for line in plan["explanations"][:80]:
            print(f"  {line}")
        for i, step in enumerate(plan["planned_steps"], 1):
            print(f"  step {i}: {step}")
        return 0
    if a.cmd in ("authorize", "revoke", "accept"):
        return _owner_action(a.cmd, a, tickets)
    if a.cmd in ("pause", "stop"):
        from .orchestrator import OrchestratorError, set_flag

        try:
            path = set_flag(a.cmd, _state_dir(False))
        except OrchestratorError as exc:
            print(f"ERROR: {exc}")
            return 1
        print(f"{a.cmd.upper()} flag written: {path} (honoured between steps; `devtools resume` clears it)")
        return 0
    if a.cmd == "resume":
        from .orchestrator import OrchestratorError, clear_flags

        kinds = ("pause", "stop", "hold") if a.clear_hold else ("pause", "stop")
        try:
            removed = clear_flags(_state_dir(a.adapter == "mock"), kinds)
        except OrchestratorError as exc:
            print(f"ERROR: {exc}")
            return 1
        print("cleared flags: " + (", ".join(x.name for x in removed) or "none"))
        if a.adapter:
            return _execute(a)
        print("run `devtools resume --adapter mock|claude [--model M]` to continue an unfinished session")
        return 0
    if a.cmd == "monitor":
        from .orchestrator import OrchestratorError, monitor_summary

        try:
            print(monitor_summary(_state_dir(a.mock)))
        except OrchestratorError as exc:
            print(f"ERROR: {exc}")
            return 1
        return 0
    if a.cmd == "report":
        from .orchestrator import OrchestratorError, write_last_report

        try:
            path = write_last_report(_state_dir(a.mock))
        except OrchestratorError as exc:
            print(f"ERROR: {exc}")
            return 1
        if path is None:
            print("no orchestrator session recorded; nothing written")
            return 1
        print(f"wrote {path}")
        return 0
    if a.cmd in PLANNED:
        print(f"PLANNED: `devtools {a.cmd}` is not implemented ({PLANNED[a.cmd]}). Nothing was changed.")
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
