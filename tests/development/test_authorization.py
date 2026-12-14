"""DEV-003: protected owner authorization. Uses tmp_path stores only; never the real ~/.config or tickets."""

import copy
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from devtools import authorization as auth
from devtools.authorization import (APPROVAL_STORE_ENV, INTEGRITY_FAILED, REPO_ROOT, ApprovalStore,
                                    AuthorizationError, Permissions, check_changed_paths, cli_accept, cli_authorize,
                                    cli_revoke, default_store_path, require_owner_confirmation, revision_hash)
from devtools.tickets import TICKETS_DIR, load_tickets

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
TTY = lambda: True  # noqa: E731
NO_TTY = lambda: False  # noqa: E731


def make_ticket(tid="DEV-003", chapter="01", **over):
    t = {
        "id": tid, "title": "Protected owner authorization", "description": "desc", "chapter": chapter,
        "scope": "required", "dependencies": [], "implementation_requirements": ["a"], "subtasks": [],
        "acceptance_criteria": ["reject unapproved"], "required_tests": ["tests/development/test_authorization.py"],
        "allowed_paths": ["devtools/", "tests/development/"], "security_considerations": ["x"],
        "workflow_status": "in_progress", "verification": {"status": "not_run", "evidence": []},
        "authorization": {"state": "proposed", "approval_reference": None, "revision_hash": None,
                          "expires_at": None},
        "notes": "", "updated_at": "2026-12-13T10:15:00Z",
    }
    t.update(over)
    return t


@pytest.fixture
def approvals(tmp_path, monkeypatch):
    path = tmp_path / "cfg" / "approvals.json"
    monkeypatch.setenv(APPROVAL_STORE_ENV, str(path))
    return ApprovalStore()


def test_store_path_from_env_and_outside_repo(approvals, tmp_path):
    assert approvals.path == tmp_path / "cfg" / "approvals.json"
    assert default_store_path() == approvals.path
    assert REPO_ROOT not in approvals.path.resolve().parents


def test_store_inside_repo_refused(monkeypatch):
    monkeypatch.setenv(APPROVAL_STORE_ENV, str(REPO_ROOT / "approvals.json"))
    with pytest.raises(AuthorizationError):
        default_store_path()
    with pytest.raises(AuthorizationError):
        ApprovalStore()
    with pytest.raises(AuthorizationError):
        ApprovalStore(REPO_ROOT / "devtools" / "x" / ".." / "approvals.json")


def test_approve_and_check_ok(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", expires_at=NOW + timedelta(days=7), now=NOW)
    d = approvals.check(t, now=NOW + timedelta(days=1))
    assert d.ok, d.reason
    assert d.permissions == Permissions(allowed_paths=["devtools/", "tests/development/"])
    assert d.permissions.network is False and d.permissions.git_commit is False
    assert d.permissions.paid_budget_usd == 0.0 and d.permissions.model is None
    # file mode 0600 for store and key, schema_version + hmac present
    assert stat.S_IMODE(approvals.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(approvals.key_path.stat().st_mode) == 0o600
    doc = json.loads(approvals.path.read_text())
    assert doc["schema_version"] == "1.0" and len(doc["hmac"]) == 64


def test_custom_permissions_round_trip(approvals):
    t = make_ticket()
    perms = Permissions(allowed_paths=["devtools/"], network=False, model="local-llama", paid_budget_usd=0.0,
                        git_commit=True)
    approvals.approve(t, approved_by="owner", permissions=perms, now=NOW)
    assert approvals.check(t, now=NOW).permissions == perms
    assert Permissions.from_dict(perms.to_dict()) == perms


def test_unapproved_rejected(approvals):
    d = approvals.check(make_ticket(), now=NOW)
    assert not d.ok and "no owner approval" in d.reason and d.permissions is None


def test_expired_rejected(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", expires_at=NOW + timedelta(days=1), now=NOW)
    d = approvals.check(t, now=NOW + timedelta(days=2))
    assert not d.ok and "expired" in d.reason
    with pytest.raises(AuthorizationError):
        approvals.approve(t, approved_by="owner", expires_at=NOW - timedelta(seconds=1), now=NOW)


def test_revoked_rejected(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    approvals.revoke("DEV-003", reason="scope unclear", now=NOW)
    d = approvals.check(t, now=NOW)
    assert not d.ok and "revoked" in d.reason and "scope unclear" in d.reason


@pytest.mark.parametrize("field,value", [
    ("allowed_paths", ["devtools/", "tests/development/", "security_agent/"]),
    ("acceptance_criteria", ["something weaker"]),
    ("title", "Other title"),
    ("dependencies", ["DEV-001"]),
])
def test_modified_ticket_rejected(approvals, field, value):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    changed = copy.deepcopy(t)
    changed[field] = value
    d = approvals.check(changed, now=NOW)
    assert not d.ok and "revision hash mismatch" in d.reason


def test_evidence_only_change_still_ok(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    t2 = copy.deepcopy(t)
    t2["verification"] = {"status": "passed", "evidence": ["pytest: 10 passed"]}
    t2["workflow_status"] = "review"
    t2["notes"] = "done"
    t2["updated_at"] = "2026-12-15T00:00:00Z"
    t2["authorization"]["state"] = "authorized"
    assert revision_hash(t2) == revision_hash(t)
    assert approvals.check(t2, now=NOW).ok


def test_chapter_membership_frozen(approvals):
    a, b = make_ticket("DEV-001"), make_ticket("DEV-002", allowed_paths=["devtools/"])
    approvals.approve_chapter("01", [a, b], approved_by="owner", expires_at=NOW + timedelta(days=3), now=NOW)
    da = approvals.check(a, now=NOW)
    assert da.ok and da.permissions.allowed_paths == ["devtools/", "tests/development/"]
    assert approvals.check(b, now=NOW).permissions.allowed_paths == ["devtools/"]
    assert approvals.check_chapter("01", [a, b], now=NOW).ok
    # a ticket added to the chapter later is not covered
    late = make_ticket("DEV-099")
    d = approvals.check(late, now=NOW)
    assert not d.ok and "membership" in d.reason
    d = approvals.check_chapter("01", [a, b, late], now=NOW)
    assert not d.ok and "membership changed" in d.reason and "DEV-099" in d.reason
    # removing a member also changes membership
    assert not approvals.check_chapter("01", [a], now=NOW).ok
    # moving a member to another chapter is detected
    moved = copy.deepcopy(a)
    moved["chapter"] = "02"
    d = approvals.check(moved, now=NOW)
    assert not d.ok and "membership changed" in d.reason
    # modifying a member invalidates it; revoking one member blocks it; expiry blocks all
    mod = copy.deepcopy(b)
    mod["allowed_paths"] = ["/"]
    assert "mismatch" in approvals.check(mod, now=NOW).reason
    approvals.revoke("DEV-002", now=NOW)
    assert not approvals.check(b, now=NOW).ok
    assert "expired" in approvals.check(a, now=NOW + timedelta(days=4)).reason


def test_tampered_store_detected(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    doc = json.loads(approvals.path.read_text())
    doc["content"]["approvals"]["DEV-003"]["permissions"]["git_commit"] = True
    approvals.path.write_text(json.dumps(doc))
    d = approvals.check(t, now=NOW)
    assert not d.ok and d.reason == INTEGRITY_FAILED
    with pytest.raises(AuthorizationError):
        approvals.approve(make_ticket("DEV-004"), approved_by="owner", now=NOW)


def test_naive_forged_store_and_missing_key_detected(approvals):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    # an agent writing a plausible store without the key's tag
    doc = json.loads(approvals.path.read_text())
    doc["content"]["approvals"]["DEV-004"] = dict(doc["content"]["approvals"]["DEV-003"], ticket_id="DEV-004")
    doc["hmac"] = "0" * 64
    approvals.path.write_text(json.dumps(doc))
    assert approvals.check(make_ticket("DEV-004"), now=NOW).reason == INTEGRITY_FAILED
    # garbage and a deleted key both fail closed
    approvals.path.write_text("{not json")
    assert approvals.check(t, now=NOW).reason == INTEGRITY_FAILED
    approvals.key_path.unlink()
    assert approvals.check(t, now=NOW).reason == INTEGRITY_FAILED


def test_interrupted_write_keeps_old_store(approvals, monkeypatch):
    t = make_ticket()
    approvals.approve(t, approved_by="owner", now=NOW)
    before = approvals.path.read_bytes()

    def boom(src, dst):
        raise OSError("simulated crash between tmp write and replace")

    monkeypatch.setattr(auth.os, "replace", boom)
    with pytest.raises(OSError):
        approvals.approve(make_ticket("DEV-004"), approved_by="owner", now=NOW)
    monkeypatch.undo()
    assert approvals.path.read_bytes() == before
    assert not [p for p in approvals.path.parent.iterdir() if p.name.endswith(".tmp")]
    assert approvals.check(t, now=NOW).ok
    assert not approvals.check(make_ticket("DEV-004"), now=NOW).ok


def test_owner_confirmation_requires_tty_and_exact_text():
    calls = []

    def fake_input(prompt):
        calls.append(prompt)
        return "DEV-003"

    with pytest.raises(AuthorizationError, match="interactive"):
        require_owner_confirmation("DEV-003", input_fn=fake_input, isatty=NO_TTY)
    assert calls == []  # never even prompted
    with pytest.raises(AuthorizationError, match="did not match"):
        require_owner_confirmation("DEV-003", input_fn=lambda p: "yes", isatty=TTY)

    def eof(prompt):
        raise EOFError

    with pytest.raises(AuthorizationError):
        require_owner_confirmation("DEV-003", input_fn=eof, isatty=TTY)
    require_owner_confirmation("DEV-003", input_fn=fake_input, isatty=TTY)


def test_default_confirmation_refuses_under_pytest_without_tty(monkeypatch):
    import io
    monkeypatch.setattr(auth.sys, "stdin", io.StringIO("DEV-003\n"))
    with pytest.raises(AuthorizationError, match="interactive"):
        require_owner_confirmation("DEV-003", input_fn=lambda p: "DEV-003")


def test_cli_authorize_and_revoke(approvals):
    t = make_ticket()
    with pytest.raises(AuthorizationError):
        cli_authorize("DEV-003", tickets=[t], store=approvals, input_fn=lambda p: "DEV-003", isatty=NO_TTY)
    assert not approvals.path.exists()  # nothing written, no key created
    assert not approvals.key_path.exists()
    msg = cli_authorize("dev-003", tickets=[t], store=approvals, days=7, input_fn=lambda p: "DEV-003",
                        isatty=TTY, now=NOW)
    assert "authorized until 2026-12-21T12:00:00Z" in msg
    assert approvals.check(t, now=NOW + timedelta(days=6)).ok
    assert not approvals.check(t, now=NOW + timedelta(days=8)).ok
    with pytest.raises(AuthorizationError):
        cli_authorize("NOPE-1", tickets=[t], store=approvals, input_fn=lambda p: "NOPE-1", isatty=TTY)
    with pytest.raises(AuthorizationError):
        cli_revoke("DEV-003", tickets=[t], store=approvals, input_fn=lambda p: "DEV-003", isatty=NO_TTY)
    assert approvals.check(t, now=NOW).ok
    cli_revoke("DEV-003", tickets=[t], store=approvals, input_fn=lambda p: "DEV-003", isatty=TTY, now=NOW)
    assert "revoked" in approvals.check(t, now=NOW).reason


def _ticket_copy(tmp_path, tid="DEV-001", **over):
    """Copy a real ticket file into tmp_path/tickets and return (tickets_dir, loaded tickets)."""
    tdir = tmp_path / "tickets"
    tdir.mkdir(exist_ok=True)
    data = json.loads((TICKETS_DIR / f"{tid}.json").read_text())
    data.update(over)
    (tdir / f"{tid}.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return tdir, load_tickets(tdir)


def test_cli_accept_refuses_unverified_and_wrong_status(approvals, tmp_path):
    tdir, ts = _ticket_copy(tmp_path, verification={"status": "not_run", "evidence": []},
                            workflow_status="review")
    with pytest.raises(AuthorizationError, match="verification"):
        cli_accept("DEV-001", tickets=ts, store=approvals, tickets_dir=tdir, input_fn=lambda p: "DEV-001",
                   isatty=TTY)
    tdir, ts = _ticket_copy(tmp_path, verification={"status": "passed", "evidence": ["x"]},
                            workflow_status="in_progress")
    before = (tdir / "DEV-001.json").read_bytes()
    with pytest.raises(AuthorizationError, match="workflow_status"):
        cli_accept("DEV-001", tickets=ts, store=approvals, tickets_dir=tdir, input_fn=lambda p: "DEV-001",
                   isatty=TTY)
    assert (tdir / "DEV-001.json").read_bytes() == before


def test_cli_accept_requires_tty(approvals, tmp_path):
    tdir, ts = _ticket_copy(tmp_path, verification={"status": "passed", "evidence": ["pytest ok"]},
                            workflow_status="review")
    before = (tdir / "DEV-001.json").read_bytes()
    with pytest.raises(AuthorizationError, match="interactive"):
        cli_accept("DEV-001", tickets=ts, store=approvals, tickets_dir=tdir, input_fn=lambda p: "DEV-001",
                   isatty=NO_TTY)
    assert (tdir / "DEV-001.json").read_bytes() == before


def test_cli_accept_writes_ticket_copy(approvals, tmp_path):
    real_before = (TICKETS_DIR / "DEV-001.json").read_bytes()
    tdir, ts = _ticket_copy(tmp_path, verification={"status": "passed", "evidence": ["pytest: 5 passed"]},
                            workflow_status="review")
    msg = cli_accept("DEV-001", tickets=ts, store=approvals, tickets_dir=tdir, input_fn=lambda p: "DEV-001",
                     isatty=TTY, now=NOW)
    assert "accepted" in msg
    raw = (tdir / "DEV-001.json").read_text()
    assert raw.endswith("}\n")
    data = json.loads(raw)
    assert raw == json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    assert data["workflow_status"] == "accepted"
    assert data["authorization"]["state"] == "authorized"
    assert data["authorization"]["approval_reference"] == "owner via devtools accept 2026-12-14T12:00:00Z"
    assert data["authorization"]["revision_hash"] == revision_hash(ts[0])
    assert data["verification"]["evidence"] == ["pytest: 5 passed"]
    assert "_file" not in data
    content = approvals.load()
    assert content["acceptances"]["DEV-001"]["revision_hash"] == revision_hash(ts[0])
    assert (TICKETS_DIR / "DEV-001.json").read_bytes() == real_before  # real ticket untouched


def test_cli_accept_refuses_if_file_changed_on_disk(approvals, tmp_path):
    tdir, ts = _ticket_copy(tmp_path, verification={"status": "passed", "evidence": ["ok"]},
                            workflow_status="review")
    data = json.loads((tdir / "DEV-001.json").read_text())
    data["allowed_paths"] = ["/"]
    (tdir / "DEV-001.json").write_text(json.dumps(data, indent=2) + "\n")
    with pytest.raises(AuthorizationError, match="changed on disk"):
        cli_accept("DEV-001", tickets=ts, store=approvals, tickets_dir=tdir, input_fn=lambda p: "DEV-001",
                   isatty=TTY)


def test_check_changed_paths(tmp_path):
    allowed = ["devtools/", "tests/development/", "README.md"]
    sp = [tmp_path / "approvals.json", tmp_path / "approvals.json.key"]
    ok = ["devtools/gitops.py", "./devtools/x.py", "tests/development/test_git.py", "README.md"]
    assert check_changed_paths(allowed, ok, store_paths=sp) == []
    bad = {
        "security_agent/pipeline.py": "outside allowed_paths",
        "README.md.bak": "outside allowed_paths",
        "/etc/passwd": "absolute",
        "devtools/../security_agent/x.py": "traversal",
        "devtools/.env": "secret",
        ".env.local": "secret",
        "devtools/server.pem": "secret",
        "devtools/id.key": "secret",
        "project/tickets/DEV-003.json": "ticket files",
        "devtools/.git/config": ".git",
        ".git/hooks/pre-commit": ".git",
    }
    v = check_changed_paths(allowed + ["project/tickets/", ".git/", ""], list(bad), store_paths=sp)
    for path, why in bad.items():
        assert any(x.startswith(f"{path}:") and why in x for x in v), (path, v)
    assert any("invalid allowed_paths entry ''" in x for x in v)
    assert check_changed_paths(["/"], ["devtools/a.py"], store_paths=sp)
    assert check_changed_paths(["../"], ["devtools/a.py"], store_paths=sp)
    # the approval store is always forbidden, even if (mis)allowed
    root = tmp_path / "repo"
    root.mkdir()
    v = check_changed_paths(["cfg/"], ["cfg/approvals.json"], root=root,
                            store_paths=[root / "cfg" / "approvals.json"])
    assert v and "approval store" in v[0]


def test_symlink_escaping_repo_rejected(tmp_path):
    root = tmp_path / "repo"
    (root / "devtools").mkdir(parents=True)
    os.symlink(tmp_path, root / "devtools" / "escape")
    v = check_changed_paths(["devtools/"], ["devtools/escape/x.py"], root=root, store_paths=[])
    assert v and "outside the repository" in v[0]


def test_real_tickets_revision_hash_is_stable():
    ts = load_tickets()
    assert all(len(revision_hash(t)) == 64 for t in ts)
    assert len({revision_hash(t) for t in ts}) == len(ts)
