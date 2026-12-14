"""CLI wiring for DEV-003/006/009 commands. Uses tmp state dirs and a tmp approval store only."""

import json

import pytest

import devtools.__main__ as cli
from devtools import orchestrator as orc

pytest.importorskip("devtools.authorization")
pytest.importorskip("devtools.adapter")
from devtools import authorization  # noqa: E402


@pytest.fixture
def tmpenv(tmp_path, monkeypatch):
    monkeypatch.setenv("DEVTOOLS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "owner" / "approvals.json"))
    for k in ("DEVTOOLS_MAX_ITERATIONS", "DEVTOOLS_MAX_ATTEMPTS", "DEVTOOLS_NOTIFICATIONS"):
        monkeypatch.delenv(k, raising=False)
    return tmp_path


def test_existing_read_only_commands_still_work(tmpenv, capsys):
    assert cli.main(["tickets", "--ready"]) == 0
    assert cli.main(["ticket", "DEV-006"]) == 0
    assert '"id": "DEV-006"' in capsys.readouterr().out
    assert cli.main(["propose"]) == 2
    assert "PLANNED" in capsys.readouterr().out


def test_run_without_adapter_is_refused(tmpenv, capsys):
    assert cli.main(["run"]) == 2
    assert "requires --adapter" in capsys.readouterr().out
    assert cli.main(["run", "--adapter", "claude"]) == 2
    assert "requires an explicit --model" in capsys.readouterr().out
    assert not (tmpenv / "state").exists()


def test_dry_run_keeps_legacy_output_and_adds_orchestrator_explanation(tmpenv, capsys):
    assert cli.main(["run", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("DRY RUN — no model calls")
    assert "Eligible:" in out and "Orchestrator selection" in out and "selected: none" in out
    assert "approval store: no owner approval" in out
    assert not (tmpenv / "state").exists() and not (tmpenv / "owner").exists()  # nothing written


def test_owner_commands_refused_without_tty(tmpenv, capsys, monkeypatch):
    # pytest's stdin is not a TTY: an agent/script cannot authorize, revoke or accept
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    for argv in (["authorize", "DEV-006"], ["revoke", "DEV-006"], ["accept", "DEV-006"]):
        assert cli.main(argv) == 1
        assert "REFUSED" in capsys.readouterr().out
    assert not (tmpenv / "owner" / "approvals.json").exists()


def test_owner_commands_wire_through(tmpenv, capsys, monkeypatch):
    seen = {}

    def fake(name):
        def f(ticket_id, **kw):
            seen[name] = (ticket_id, kw)
            if ticket_id == "BAD-1":
                raise authorization.AuthorizationError("nope")
            return f"{name} ok {ticket_id}"
        return f

    for name in ("cli_authorize", "cli_revoke", "cli_accept"):
        monkeypatch.setattr(authorization, name, fake(name))
    monkeypatch.setattr(cli, "TICKETS_DIR", tmpenv / "tickets")
    assert cli.main(["authorize", "DEV-006", "--days", "3"]) == 0
    assert seen["cli_authorize"][1]["days"] == 3 and "cli_authorize ok DEV-006" in capsys.readouterr().out
    assert cli.main(["revoke", "DEV-006", "--reason", "x"]) == 0 and seen["cli_revoke"][1]["reason"] == "x"
    assert cli.main(["accept", "DEV-006"]) == 0
    assert seen["cli_accept"][1]["tickets_dir"] == tmpenv / "tickets"
    assert str(seen["cli_accept"][1]["store"].path) == str(tmpenv / "owner" / "approvals.json")
    capsys.readouterr()
    assert cli.main(["authorize", "BAD-1"]) == 1
    assert "REFUSED: nope" in capsys.readouterr().out


def test_pause_stop_resume_monitor_report(tmpenv, capsys):
    state = tmpenv / "state"
    assert cli.main(["monitor"]) == 0
    assert "no orchestrator session recorded" in capsys.readouterr().out
    assert cli.main(["report"]) == 1
    assert cli.main(["pause"]) == 0 and (state / "orchestrator" / "PAUSE").exists()
    assert cli.main(["stop"]) == 0 and (state / "orchestrator" / "STOP").exists()
    capsys.readouterr()
    assert cli.main(["monitor"]) == 0
    assert "flags: stop" in capsys.readouterr().out
    assert cli.main(["resume"]) == 0
    assert not (state / "orchestrator" / "PAUSE").exists() and not (state / "orchestrator" / "STOP").exists()
    # record a session state and generate its report
    st = orc.new_state(orc.SessionLimits())
    st["status"] = "finished"
    orc.atomic_write_json(state / "orchestrator" / "state.json", st)
    capsys.readouterr()
    assert cli.main(["monitor"]) == 0
    assert st["session_id"] in capsys.readouterr().out
    assert cli.main(["report"]) == 0
    assert (state / "reports" / f"session-{st['session_id']}.md").exists()


def test_run_mock_adapter_uses_isolated_state(tmpenv, capsys, monkeypatch):
    from .test_orchestrator import HOST_HAS_SANDBOX, NEEDS_MACOS_SANDBOX

    if not HOST_HAS_SANDBOX:
        pytest.skip(NEEDS_MACOS_SANDBOX)
    t = json.loads((cli.TICKETS_DIR / "DEV-006.json").read_text())
    t["id"], t["dependencies"], t["workflow_status"], t["required_tests"] = "TST-001", [], "backlog", []
    monkeypatch.setattr(cli, "load_tickets", lambda: [t])
    tickets_dir = tmpenv / "tickets"
    tickets_dir.mkdir()
    (tickets_dir / "TST-001.json").write_text(json.dumps(t))
    monkeypatch.setattr(orc, "TICKETS_DIR", tickets_dir)
    (tmpenv / "repo").mkdir()
    monkeypatch.setattr(orc.run_session, "__kwdefaults__", {**orc.run_session.__kwdefaults__,
                                                           "tickets_dir": tickets_dir, "repo_root": tmpenv / "repo"})
    authorization.ApprovalStore().approve(t, approved_by="owner")
    assert cli.main(["run", "--adapter", "mock"]) == 0
    out = capsys.readouterr().out
    assert "MOCK adapter: illustrative only" in out and "finished" in out
    st = json.loads((tmpenv / "state" / "mock" / "orchestrator" / "state.json").read_text())
    rec = st["tickets"]["TST-001"]
    assert rec["outcome"] == "blocked" and all(a["session_ok"] is False for a in rec["attempts"])
    assert not (tmpenv / "state" / "orchestrator").exists()  # real state untouched
    assert cli.main(["report", "--mock"]) == 0
