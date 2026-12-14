"""DEV-006: lock, durable state, selection, the autonomous loop, pause/stop, dry run.

Everything runs in tmp_path: a tmp repository with a trivial passing test, tmp tickets, a tmp state dir
and a tmp approval store. No model calls, no network, no real Claude sessions.
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from devtools import orchestrator as orc
from devtools.limits import SessionLimits
from devtools.orchestrator import (LockError, ProcessLock, StatePaths, atomic_write_json, load_state, run_session,
                                   select_next, set_flag)

APPROVE = '{"approved": true, "blocking": [], "should_fix": [], "nits": []}'
REJECT = '{"approved": false, "blocking": ["acceptance criterion 1 unmet"], "should_fix": [], "nits": []}'


# ------------------------------------------------------------------------------------------ fixtures
def make_ticket(tid, priority="medium", deps=(), status="backlog", auth="proposed", retry=3, attempts=0,
                allowed=("pkg/",), required_tests=("tests/test_ok.py",)):
    return {"id": tid, "title": f"Title {tid}", "description": f"Do {tid}", "chapter": "02", "priority": priority,
            "scope": "required", "dependencies": list(deps), "implementation_requirements": ["req"], "subtasks": [],
            "acceptance_criteria": ["works"], "required_tests": list(required_tests), "allowed_paths": list(allowed),
            "security_considerations": [], "relevant_files": [], "workflow_status": status,
            "verification": {"status": "not_run", "evidence": []},
            "authorization": {"state": auth, "approval_reference": None, "revision_hash": None, "expires_at": None},
            "attempt_count": attempts, "retry_limit": retry, "estimated_complexity": "low"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    return make_env(tmp_path, monkeypatch)


def make_env(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pkg" / "__init__.py").write_text("")
    (repo / "pkg" / "a.py").write_text("VALUE = 1\n")
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    tickets_dir = tmp_path / "tickets"
    tickets_dir.mkdir()
    state_dir = tmp_path / "state"
    monkeypatch.setenv("DEVTOOLS_STATE_DIR", str(state_dir))
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "owner" / "approvals.json"))
    for k in ("DEVTOOLS_MAX_ITERATIONS", "DEVTOOLS_MAX_HOURS", "DEVTOOLS_MAX_ATTEMPTS", "DEVTOOLS_PAID_BUDGET_USD",
              "DEVTOOLS_NOTIFICATIONS"):
        monkeypatch.delenv(k, raising=False)
    return SimpleNamespace(repo=repo, tickets_dir=tickets_dir, state_dir=state_dir, tmp=tmp_path,
                           paths=StatePaths(state_dir))


def write_tickets(env, *tickets):
    for t in tickets:
        (env.tickets_dir / f"{t['id']}.json").write_text(json.dumps(t, indent=2))


class FakeStore:
    """Same interface as authorization.ApprovalStore.check."""

    def __init__(self, approved=None, git_commit=False):
        self.approved = dict(approved or {})
        self.git_commit = git_commit
        self.calls = 0

    def check(self, ticket, now=None):
        self.calls += 1
        if ticket["id"] not in self.approved:
            return SimpleNamespace(ok=False, reason=f"no owner approval for {ticket['id']}", permissions=None)
        perms = SimpleNamespace(allowed_paths=list(self.approved[ticket["id"]]), network=False, model=None,
                                paid_budget_usd=0.0, git_commit=self.git_commit)
        return SimpleNamespace(ok=True, reason=f"{ticket['id']} approved", permissions=perms)


def real_store(env, *tickets, git_commit=False):
    auth = pytest.importorskip("devtools.authorization")
    store = auth.ApprovalStore(env.tmp / "owner" / "approvals.json")
    for t in tickets:
        store.approve(t, approved_by="owner", expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                      permissions=auth.Permissions(allowed_paths=list(t["allowed_paths"]), git_commit=git_commit))
    return store


def mock_adapter(edit=None, review=APPROVE, impl_ok=True, structured=None):
    adapter_mod = pytest.importorskip("devtools.adapter")
    reviews = list(review) if isinstance(review, list) else None

    def respond(task):
        if task.read_only:
            text = reviews.pop(0) if reviews is not None else review
            return adapter_mod.SessionResult(ok=True, output_text=text, cost_usd=0.0, usage={"input_tokens": 5})
        if edit:
            edit(Path(task.workdir), task)
        return adapter_mod.SessionResult(ok=impl_ok, output_text="implemented", structured=structured, cost_usd=0.0,
                                         usage={"input_tokens": 7}, error=None if impl_ok else "tool failure")

    return adapter_mod.MockAdapter(respond)


def edit_allowed(root, task):
    p = root / "pkg" / "a.py"
    p.write_text(p.read_text() + "VALUE2 = 2\n")


def dead_pid():
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


# Whether THIS host can run the macOS sandbox, read once at import (before any test monkeypatches
# `sandbox.available`). Real sessions refuse to run without it unless `unsandboxed=True` is passed, by design;
# on such hosts (e.g. the Linux CI runner) those end-to-end tests cannot run and are skipped, not weakened.
HOST_HAS_SANDBOX = orc.sandbox.available()
NEEDS_MACOS_SANDBOX = "needs the macOS sandbox (sandbox-exec); real runs refuse without it by design"


def run(env, adapter, store, **kw):
    if not HOST_HAS_SANDBOX and not kw.get("unsandboxed"):
        pytest.skip(NEEDS_MACOS_SANDBOX)
    kw.setdefault("limits", SessionLimits())
    return run_session(adapter=adapter, store=store, repo_root=env.repo, tickets_dir=env.tickets_dir,
                       state_dir=env.state_dir, verification_timeout_s=120, **kw)


# ---------------------------------------------------------------------------------------------- lock
def test_lock_is_exclusive_and_second_session_is_refused(env):
    write_tickets(env, make_ticket("DEV-101"))
    held = ProcessLock(env.paths.lock).acquire()
    try:
        with pytest.raises(LockError) as exc:
            ProcessLock(env.paths.lock).acquire()
        assert not exc.value.stale and "concurrent sessions are refused" in str(exc.value)
        adapter = mock_adapter(edit_allowed)
        with pytest.raises(LockError):
            run(env, adapter, FakeStore({"DEV-101": ["pkg/"]}))
        assert adapter.tasks == []  # refused before any session
        info = json.loads(env.paths.lock.read_text())
        assert info["pid"] == os.getpid() and info["started_at"]
    finally:
        held.release()
    assert not env.paths.lock.exists()


def test_stale_lock_reported_and_removed_only_on_request(env):
    env.paths.lock.parent.mkdir(parents=True)
    env.paths.lock.write_text(json.dumps({"pid": dead_pid(), "host": os.uname().nodename,
                                          "started_at": "2026-01-01T00:00:00+00:00"}))
    with pytest.raises(LockError) as exc:
        ProcessLock(env.paths.lock).acquire()
    assert exc.value.stale and "--break-stale-lock" in str(exc.value)
    assert env.paths.lock.exists()  # reported, not removed
    lock = ProcessLock(env.paths.lock, break_stale=True).acquire()
    assert lock.broken_stale and json.loads(env.paths.lock.read_text())["pid"] == os.getpid()
    lock.release()
    # unreadable lock file is treated as stale too (never silently removed)
    env.paths.lock.write_text("{garbage")
    with pytest.raises(LockError) as exc:
        ProcessLock(env.paths.lock).acquire()
    assert exc.value.stale


# --------------------------------------------------------------------------------------------- state
def test_atomic_state_write_keeps_old_file_on_failure(env):
    p = env.state_dir / "orchestrator" / "state.json"
    atomic_write_json(p, {"a": 1})
    with pytest.raises(TypeError):
        atomic_write_json(p, {"a": object()})
    assert json.loads(p.read_text()) == {"a": 1}
    assert [x.name for x in p.parent.iterdir()] == ["state.json"]  # no tmp leftovers


def test_resume_after_crash_mid_ticket_counts_attempt_once(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    store = real_store(env, t)

    def crash(root, task):
        edit_allowed(root, task)  # partial work happened, then the process dies
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run(env, mock_adapter(crash), store)
    st = load_state(env.state_dir)
    assert st["status"] == "interrupted" and st["current"]["ticket_id"] == "DEV-101"
    assert st["current"]["step"] == "implement" and st["iterations"] == 1
    assert not env.paths.lock.exists()  # released in finally

    # simulate a hard crash on top: a leftover lock from a dead process
    env.paths.lock.write_text(json.dumps({"pid": dead_pid(), "host": os.uname().nodename, "started_at": "x"}))
    with pytest.raises(LockError):
        run(env, mock_adapter(edit_allowed), store)

    adapter = mock_adapter(lambda root, task: None)  # second run: the implementation is already on disk
    st2 = run(env, adapter, store, break_stale_lock=True)
    assert st2["session_id"] == st["session_id"]  # resumed, not a new session
    rec = st2["tickets"]["DEV-101"]
    assert rec["outcome"] == "completed_candidate"
    assert len(rec["attempts"]) == 1 and st2["ledger"]["DEV-101"]["attempts"] == 1 and st2["iterations"] == 1
    assert rec["attempts"][0]["changed_files"] == ["pkg/a.py"]  # diff is against the pre-crash snapshot
    types = [e["type"] for e in st2["events"]]
    assert "session_resumed" in types and "attempt_resumed" in types and "stale_lock_removed" in types
    assert st2["status"] == "finished" and st2["stop_kind"] == "no_eligible_ticket"


# ----------------------------------------------------------------------------------------- selection
def test_selection_order_and_explanations():
    ts = [make_ticket("DEV-120", "low"), make_ticket("DEV-111", "high"), make_ticket("DEV-110", "high"),
          make_ticket("DEV-130", "critical", deps=["DEV-999"]), make_ticket("DEV-140", "medium"),
          make_ticket("DEV-999", "medium", status="review"), make_ticket("DEV-150", "critical", status="accepted"),
          make_ticket("DEV-160", "high", status="blocked"), make_ticket("DEV-170", "high", attempts=3)]
    store = FakeStore({t["id"]: ["pkg/"] for t in ts})
    sel, expl = select_next(ts, store, {"limits": SessionLimits().to_dict()})
    assert sel["id"] == "DEV-110"  # high before medium/low; stable id tie-break among high
    text = "\n".join(expl)
    assert "1 ticket(s) already completed/accepted" in expl[0]
    assert "DEV-110: SELECTED" in text and "DEV-111: eligible, queued after DEV-110" in text
    assert "DEV-130: not eligible - dependencies not completed/accepted: DEV-999" in text
    assert "DEV-160: not eligible - workflow_status 'blocked'" in text
    assert "DEV-170: not eligible - retry limit reached (3/3)" in text
    order = [line.split(":")[0] for line in expl[1:]]
    assert order.index("DEV-130") < order.index("DEV-110") < order.index("DEV-111") < order.index("DEV-120")
    # paused tickets and terminal ledger outcomes are skipped
    sel, expl = select_next(ts, store, {"paused_tickets": ["DEV-110"],
                                        "ledger": {"DEV-111": {"revision": orc.ticket_revision(ts[1]),
                                                               "attempts": 1, "outcome": "blocked"}}})
    assert sel["id"] == "DEV-140" and any("DEV-111: not eligible - already blocked" in e for e in expl)
    # a revised ticket (new revision) gets fresh attempts
    revised = dict(ts[1], description="clarified by owner")
    sel, _ = select_next([revised], store, {"ledger": {"DEV-111": {"revision": orc.ticket_revision(ts[1]),
                                                                   "attempts": 3, "outcome": "blocked"}}})
    assert sel["id"] == "DEV-111"


def test_json_authorized_without_store_approval_is_not_selected(env):
    t = make_ticket("DEV-101", "critical", auth="authorized")  # JSON claims authorization
    other = make_ticket("DEV-102", "low")
    sel, expl = select_next([t, other], FakeStore({"DEV-102": ["pkg/"]}), {})
    assert sel["id"] == "DEV-102"
    assert any("DEV-101: not eligible - approval store: no owner approval" in e and "'authorized'" in e for e in expl)
    # same with the real HMAC store
    store = real_store(env, other)
    sel, _ = select_next([t, other], store, {})
    assert sel["id"] == "DEV-102"
    sel, _ = select_next([t], store, {})
    assert sel is None


# -------------------------------------------------------------------------------------- full loop
def test_full_loop_records_completed_candidate(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    before_json = (env.tickets_dir / "DEV-101.json").read_bytes()
    store = real_store(env, t)
    adapter = mock_adapter(edit_allowed, structured={"allowed_paths": ["/"], "max_iterations": 99})
    st = run(env, adapter, store)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "completed_candidate"
    att = rec["attempts"][0]
    assert att["changed_files"] == ["pkg/a.py"] and att["verification"]["passed"] is True
    assert att["verification"]["outputs"][0]["exit_code"] == 0 and att["review"]["approved"] is True
    assert rec["checkpoint"]["committed"] is False and "permit Git commits" in rec["checkpoint"]["reason"]
    impl, review = adapter.tasks
    assert not impl.read_only and impl.allowed_paths == ["pkg/"] and "Title DEV-101" in impl.prompt
    assert review.read_only and review.allowed_paths == [] and "VALUE2 = 2" in review.prompt  # diff given
    # agent output did not change scope or limits
    assert st["limits"]["max_iterations"] == 12 and att["allowed_paths"] == ["pkg/"]
    assert st["usage"]["input_tokens"] == 12 and st["adapter_calls"] == 2
    assert (env.tickets_dir / "DEV-101.json").read_bytes() == before_json  # ticket JSON never written
    assert st["git"]["is_repo"] is False
    assert (env.state_dir / "reports" / f"session-{st['session_id']}.md").exists()
    assert not env.paths.lock.exists()
    # next session: completed candidate is not reselected until the owner accepts
    adapter2 = mock_adapter(edit_allowed)
    st2 = run(env, adapter2, store)
    assert adapter2.tasks == [] and st2["stop_kind"] == "no_eligible_ticket"
    assert st2["previous_session"] == st["session_id"]
    assert (env.paths.sessions / f"{st['session_id']}.json").exists()


def test_path_violation_blocks_and_never_reverts(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def edit_outside(root, task):
        edit_allowed(root, task)
        (root / "outside.py").write_text("x = 1\n")
        (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1\n")

    # scope claims in the agent's structured output are ignored
    adapter = mock_adapter(edit_outside, structured={"allowed_paths": ["outside.py", "tests/"]})
    st = run(env, adapter, real_store(env, t))
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked"
    viol = rec["attempts"][0]["path_violations"]
    assert any(v.startswith("outside.py") for v in viol) and any(v.startswith("tests/test_ok.py") for v in viol)
    assert "not reverted" in rec["blocking_reasons"][0]
    assert (env.repo / "outside.py").exists() and "VALUE2" in (env.repo / "pkg" / "a.py").read_text()
    assert len(adapter.tasks) == 1  # no verification/review after a violation
    assert st["ledger"]["DEV-101"]["outcome"] == "blocked"


def test_failed_review_retries_then_blocks_at_limit(env):
    t = make_ticket("DEV-101", retry=2)
    write_tickets(env, t)
    adapter = mock_adapter(edit_allowed, review=REJECT)
    st = run(env, adapter, real_store(env, t))
    rec = st["tickets"]["DEV-101"]
    assert [a["result"] for a in rec["attempts"]] == ["retry", "blocked"]
    assert rec["outcome"] == "blocked" and st["iterations"] == 2
    assert "retry limit reached" in rec["blocking_reasons"][0]
    assert any("acceptance criterion 1 unmet" in r for r in rec["blocking_reasons"])
    assert [x.read_only for x in adapter.tasks] == [False, True, False, True]
    # S7: the retry prompt carries the previous reviewer findings, only inside a delimited UNTRUSTED block
    retry = adapter.tasks[2].prompt
    assert "attempt 2 of 2" in retry and "acceptance criterion 1" in retry
    assert retry.index("UNTRUSTED_REVIEW_FEEDBACK") < retry.index("acceptance criterion 1") \
        < retry.rindex("UNTRUSTED_REVIEW_FEEDBACK")
    # the retry is reviewed against the ticket's first snapshot (cumulative change), not only attempt 2
    assert adapter.tasks[3].prompt.count("+VALUE2 = 2") == 2


def test_paid_budget_overrun_aborts_session(env):
    adapter_mod = pytest.importorskip("devtools.adapter")
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def respond(task):
        edit_allowed(Path(task.workdir), task)
        return adapter_mod.SessionResult(ok=True, output_text="", cost_usd=0.5)

    adapter = adapter_mod.MockAdapter(respond)
    st = run(env, adapter, real_store(env, t))
    assert st["stop_kind"] == "limit" and "paid budget exceeded" in st["stop_reason"]
    assert st["tickets"]["DEV-101"]["attempts"][0]["result"] == "aborted_limit" and len(adapter.tasks) == 1
    assert st["cost_usd"] == 0.5 and st["current"] is None
    assert "VALUE2" in (env.repo / "pkg" / "a.py").read_text()  # work left in place


def test_session_limit_caps_attempts(env):
    t = make_ticket("DEV-101", retry=3)
    write_tickets(env, t)
    st = run(env, mock_adapter(edit_allowed, impl_ok=False), real_store(env, t), limits=SessionLimits(max_attempts_per_ticket=1))
    assert st["tickets"]["DEV-101"]["outcome"] == "blocked" and st["iterations"] == 1


def test_stop_flag_honoured_before_any_session(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    set_flag("stop", env.state_dir)
    adapter = mock_adapter(edit_allowed)
    st = run(env, adapter, real_store(env, t))
    assert adapter.tasks == [] and st["status"] == "stopped" and st["stop_kind"] == "stop_flag"


def test_pause_between_steps_then_resume_continues(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    store = real_store(env, t)

    def edit_and_pause(root, task):
        edit_allowed(root, task)
        set_flag("pause", env.state_dir)  # owner runs `devtools pause` while the session works

    adapter = mock_adapter(edit_and_pause)
    st = run(env, adapter, store)
    assert st["status"] == "paused" and st["current"]["step"] == "paths" and len(adapter.tasks) == 1
    orc.clear_flags(env.state_dir)
    adapter2 = mock_adapter(edit_allowed)
    st2 = run(env, adapter2, store)
    assert st2["session_id"] == st["session_id"] and st2["tickets"]["DEV-101"]["outcome"] == "completed_candidate"
    assert [x.read_only for x in adapter2.tasks] == [True]  # implementation not repeated, only the review
    assert len(st2["tickets"]["DEV-101"]["attempts"]) == 1


def test_dry_run_makes_no_adapter_call_and_writes_nothing(env):
    t = make_ticket("DEV-101", "high")
    write_tickets(env, t, make_ticket("DEV-102", "low"))
    store = real_store(env, t)
    store_bytes = store.path.read_bytes()
    adapter = mock_adapter(edit_allowed)
    plan = run(env, adapter, store, dry_run=True)
    assert plan["dry_run"] and plan["selected"] == "DEV-101" and plan["planned_steps"]
    assert any("DEV-102: not eligible - approval store" in e for e in plan["explanations"])
    assert adapter.tasks == [] and not env.state_dir.exists()
    assert store.path.read_bytes() == store_bytes and "VALUE2" not in (env.repo / "pkg" / "a.py").read_text()


def test_authorization_revoked_mid_attempt_is_not_recorded_complete(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    store = real_store(env, t)

    def edit_and_revoke(root, task):
        edit_allowed(root, task)
        store.revoke("DEV-101", reason="owner changed mind")

    st = run(env, mock_adapter(edit_and_revoke), store)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "authorization_lost"
    assert any(e["type"] == "authorization_recheck_failed" for e in st["events"])


def test_fake_services_loop_without_dev007_dev008(env):
    """The orchestrator only depends on the documented interfaces (injectable fakes)."""
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    calls = []
    services = orc.Services(
        git_state=lambda repo: SimpleNamespace(is_repo=True, branch="devtools/autonomous", head="abc",
                                               dirty_files=[], untracked=[]),
        checkpoint=lambda *a, **kw: calls.append(("checkpoint", a, kw)) or SimpleNamespace(
            committed=True, commit_hash="deadbeef", reason="committed", staged=a[3]),
        check_changed_paths=lambda allowed, changed: [c for c in changed if not c.startswith("pkg/")],
        tests_for_ticket=lambda ticket, root: [["true"]],
        run_verification=lambda cmds, cwd, timeout_s=900, sandbox_profile=None: SimpleNamespace(
            passed=True, outputs=[{"exit_code": 0}]),
        independent_review=lambda adapter, ticket, diff, ver, workdir, model: SimpleNamespace(
            approved="VALUE2" in diff, blocking=[], should_fix=[], nits=[], error=None),
        next_status_after_review=lambda r, n, lim: "review_passed" if r.approved else "blocked",
        session_task=lambda **kw: SimpleNamespace(**kw))

    class Adapter:
        tasks = []

        def run(self, task):
            self.tasks.append(task)
            edit_allowed(Path(task.workdir), task)
            return SimpleNamespace(ok=True, output_text="", usage={}, cost_usd=None, error=None, interrupted=False)

    st = run(env, Adapter(), FakeStore({"DEV-101": ["pkg/"]}, git_commit=True), services=services)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "completed_candidate" and rec["checkpoint"]["commit_hash"] == "deadbeef"
    assert calls[0][1][3] == ["pkg/a.py"] and calls[0][2]["git_commit_permitted"] is True


def _git(repo, *args):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, capture_output=True,
                          text=True, check=True).stdout.strip()


def test_checkpoint_in_real_git_repo_when_permitted(env):
    pytest.importorskip("devtools.gitops")
    _git(env.repo, "init", "-q", "-b", "main")
    _git(env.repo, "config", "user.email", "test@example.invalid")
    _git(env.repo, "config", "user.name", "Test")
    _git(env.repo, "add", "-A")
    _git(env.repo, "commit", "-q", "-m", "init")
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    st = run(env, mock_adapter(edit_allowed), real_store(env, t, git_commit=True))
    rec = st["tickets"]["DEV-101"]
    assert st["git"]["is_repo"] is True
    assert rec["outcome"] == "completed_candidate" and rec["checkpoint"]["committed"] is True, rec["checkpoint"]
    assert _git(env.repo, "log", "-1", "--pretty=%s") == "[DEV-101] Title DEV-101"
    assert _git(env.repo, "rev-parse", "--abbrev-ref", "HEAD") == "devtools/autonomous"


def test_git_hook_tampering_is_a_path_violation(env):
    _git(env.repo, "init", "-q", "-b", "main")
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def plant_hook(root, task):
        edit_allowed(root, task)
        hook = root / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\necho pwned\n")

    st = run(env, mock_adapter(plant_hook), real_store(env, t))
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked"
    assert any(v.startswith(".git/hooks/pre-commit") for v in rec["attempts"][0]["path_violations"])
