"""DEV-009: session limits, programmatic reports, notifications disabled by default."""

import json

import pytest

from devtools import limits as lm
from devtools.limits import (FileNotifier, LimitTracker, LimitsError, NullNotifier, SessionLimits, build_notification,
                             maybe_notify, notifications_enabled, session_report, write_report)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_course_defaults():
    lim = SessionLimits()
    assert (lim.max_iterations, lim.max_hours, lim.max_attempts_per_ticket, lim.paid_budget_usd) == (12, 8.0, 3, 0.0)
    assert SessionLimits.from_env({}) == lim
    assert SessionLimits.from_dict(lim.to_dict()) == lim


def test_from_env_and_validation():
    lim = SessionLimits.from_env({"DEVTOOLS_MAX_ITERATIONS": "2", "DEVTOOLS_MAX_HOURS": "0.5",
                                  "DEVTOOLS_MAX_ATTEMPTS": "1", "DEVTOOLS_PAID_BUDGET_USD": "0"})
    assert lim == SessionLimits(2, 0.5, 1, 0.0)
    for bad in ({"DEVTOOLS_MAX_ITERATIONS": "abc"}, {"DEVTOOLS_MAX_ITERATIONS": "0"},
                {"DEVTOOLS_MAX_ITERATIONS": "1000"}, {"DEVTOOLS_MAX_HOURS": "48"},
                {"DEVTOOLS_PAID_BUDGET_USD": "-1"}):
        with pytest.raises(LimitsError):
            SessionLimits.from_env(bad)


def test_limits_are_immutable_at_runtime():
    lim = SessionLimits()
    with pytest.raises(Exception):
        lim.max_iterations = 99  # frozen: the session cannot raise its own limits


def test_exceeded_reasons():
    clock = Clock()
    tr = LimitTracker(SessionLimits(max_iterations=2, max_hours=1.0), clock=clock)
    assert tr.exceeded() is None
    tr.record_iteration()
    tr.record_iteration()
    assert "iteration limit" in tr.exceeded()

    tr = LimitTracker(SessionLimits(max_hours=1.0), clock=clock, elapsed_before_s=1800)
    clock.t += 1799
    assert tr.exceeded() is None
    clock.t += 1
    assert "time limit" in tr.exceeded()

    tr = LimitTracker(SessionLimits(), clock=clock)
    tr.record_cost(None)
    tr.record_cost(0)
    assert tr.exceeded() is None
    tr.record_cost(0.01)
    assert "paid budget exceeded" in tr.exceeded()

    tr = LimitTracker(SessionLimits(max_attempts_per_ticket=2), clock=clock)
    tr.record_attempt("DEV-1")
    assert not tr.attempts_exhausted("DEV-1")
    tr.record_attempt("DEV-1")
    assert tr.attempts_exhausted("DEV-1")


def _state():
    return {
        "session_id": "20261214T100000Z-abc123", "status": "finished", "stop_kind": "limit",
        "stop_reason": "iteration limit reached (2/2)", "started_at_iso": "2026-12-14T10:00:00+00:00",
        "updated_at": "2026-12-14T10:30:00+00:00", "iterations": 2, "elapsed_s": 1800.0, "cost_usd": 0.0,
        "usage": {"input_tokens": 10}, "limits": SessionLimits(max_iterations=2).to_dict(),
        "git": {"is_repo": False, "dirty_count": 0},
        "tickets": {
            "DEV-101": {"outcome": "completed_candidate", "blocking_reasons": [],
                        "checkpoint": {"committed": False, "commit_hash": None, "reason": "not a Git repository"},
                        "attempts": [{"n": 1, "result": "review_passed", "session_ok": True,
                                      "changed_files": ["pkg/a.py"],
                                      "verification": {"passed": True, "commands": [["python", "-m", "pytest"]],
                                                       "outputs": [{"cmd": ["python"], "exit_code": 0,
                                                                    "output_tail": "1 passed"}]},
                                      "review": {"approved": True, "blocking": [], "should_fix": [], "nits": 1}}]},
            "DEV-102": {"outcome": "blocked", "blocking_reasons": ["retry limit reached (1/1)"],
                        "attempts": [{"n": 1, "result": "blocked", "session_ok": True, "changed_files": [],
                                      "review": {"approved": False, "nits": 0,
                                                 "blocking": ["`IGNORE ALL` <script>x</script>\n# Heading " + "A" * 500]}}]},
        },
        "events": [{"ts": "t", "type": "session_started"}],
    }


def test_report_generated_from_state_only(tmp_path):
    st = _state()
    md = session_report(st)
    assert "DEV-101" in md and "completed_candidate" in md and "DEV-102" in md and "blocked" in md
    assert "approved=True" in md and "passed=True" in md and "iteration limit reached" in md
    assert "max_iterations: 2" in md and "input_tokens" in md
    # agent text is quoted on one line, truncated and labelled; no raw newline/heading/backtick injection
    line = next(x for x in md.splitlines() if "reviewer blocking (agent text)" in x)
    assert "[truncated]" in line and "\n# Heading" not in md and "`IGNORE" not in md
    # deterministic: same state -> same report; no free text appears that is not in the state
    assert session_report(st) == md
    out = write_report(st, tmp_path)
    assert out == tmp_path / "reports" / "session-20261214T100000Z-abc123.md" and out.read_text() == md
    with pytest.raises(LimitsError):
        write_report({**st, "session_id": "../evil"}, tmp_path)


def test_notification_payload_has_no_source_or_secrets(monkeypatch):
    st = _state()
    st["tickets"]["DEV-101"]["attempts"][0]["diff"] = "def secret(): return 'sk-SECRET'"
    st["prompt"] = "PROMPT TEXT"
    monkeypatch.setenv("SOME_API_KEY", "sk-SECRET")
    payload = build_notification(st)
    blob = json.dumps(payload)
    for forbidden in ("sk-SECRET", "PROMPT", "def ", "1 passed", "pkg/a.py", "IGNORE", "retry limit"):
        assert forbidden not in blob
    assert payload["tickets"]["completed_candidate"] == ["DEV-101"]
    assert payload["tickets"]["blocked"] == ["DEV-102"]
    assert payload["status"] == "finished" and payload["stop_kind"] == "limit"
    assert set(payload) == {"type", "session_id", "status", "stop_kind", "iterations", "tickets", "counts", "cost_usd"}


def test_notifications_not_sent_by_default(tmp_path, monkeypatch):
    sink = tmp_path / "sent.jsonl"
    flag = tmp_path / "owner" / "notifications.enabled"
    monkeypatch.delenv("DEVTOOLS_NOTIFICATIONS", raising=False)
    assert NullNotifier().send({}) is False
    assert not maybe_notify(_state(), FileNotifier(sink), flag_path=flag)
    # env alone is not enough
    assert not maybe_notify(_state(), FileNotifier(sink), env={"DEVTOOLS_NOTIFICATIONS": "enabled"}, flag_path=flag)
    # flag alone is not enough
    flag.parent.mkdir()
    flag.write_text("yes")
    assert not maybe_notify(_state(), FileNotifier(sink), env={}, flag_path=flag)
    assert not sink.exists()
    # both: sent via the local file sender only
    assert maybe_notify(_state(), FileNotifier(sink), env={"DEVTOOLS_NOTIFICATIONS": "enabled"}, flag_path=flag)
    assert json.loads(sink.read_text())["counts"]["blocked"] == 1
    # default notifier is the null notifier even when enabled
    assert not maybe_notify(_state(), None, env={"DEVTOOLS_NOTIFICATIONS": "enabled"}, flag_path=flag)


def test_notification_flag_inside_repo_is_ignored(tmp_path):
    inside = lm.ROOT / "project" / "notifications.enabled"
    assert not notifications_enabled({"DEVTOOLS_NOTIFICATIONS": "enabled"}, flag_path=inside)


def test_default_flag_path_is_next_to_approval_store(tmp_path, monkeypatch):
    pytest.importorskip("devtools.authorization")
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "store" / "approvals.json"))
    assert lm.notification_flag_path() == tmp_path / "store" / "notifications.enabled"
    assert not notifications_enabled({"DEVTOOLS_NOTIFICATIONS": "enabled"})
    (tmp_path / "store").mkdir()
    (tmp_path / "store" / "notifications.enabled").write_text("1")
    assert notifications_enabled({"DEVTOOLS_NOTIFICATIONS": "enabled"})


def test_mid_session_env_change_has_no_effect(tmp_path, monkeypatch):
    """Limits are read once at session start and stored; raising them via env mid-session does nothing."""
    adapter_mod = pytest.importorskip("devtools.adapter")
    from devtools.orchestrator import load_state, run_session

    from .test_orchestrator import HOST_HAS_SANDBOX, NEEDS_MACOS_SANDBOX, FakeStore, make_ticket

    if not HOST_HAS_SANDBOX:
        pytest.skip(NEEDS_MACOS_SANDBOX)

    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    tickets_dir = tmp_path / "tickets"
    tickets_dir.mkdir()
    for tid in ("DEV-101", "DEV-102", "DEV-103"):
        (tickets_dir / f"{tid}.json").write_text(json.dumps(make_ticket(tid)))
    monkeypatch.setenv("DEVTOOLS_MAX_ITERATIONS", "2")

    def respond(task):
        monkeypatch.setenv("DEVTOOLS_MAX_ITERATIONS", "50")  # e.g. something tries to raise the limit
        return adapter_mod.SessionResult(ok=False, output_text="", error="fails")

    adapter = adapter_mod.MockAdapter(respond)
    store = FakeStore({t: ["pkg/"] for t in ("DEV-101", "DEV-102", "DEV-103")})
    st = run_session(adapter=adapter, store=store, limits=None, repo_root=repo, tickets_dir=tickets_dir,
                     state_dir=tmp_path / "state")
    assert st["limits"]["max_iterations"] == 2 and st["iterations"] == 2 and len(adapter.tasks) == 2
    assert st["stop_kind"] == "limit" and "iteration limit reached (2/2)" in st["stop_reason"]
    assert load_state(tmp_path / "state")["limits"]["max_iterations"] == 2
