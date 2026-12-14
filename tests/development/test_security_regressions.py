"""Regression tests for the chapter-02 independent review (probes P1-P13).

Each test reproduces a reviewer attack in tmp dirs, then checks the fix. No network, no model calls: the
"network" probe only tries to connect to a listener on 127.0.0.1 that this test opens itself.
"""

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from devtools import authorization, gitops, orchestrator as orc, sandbox
from devtools.adapter import MockAdapter, SessionResult, SessionTask
from devtools.limits import LimitsError, SessionLimits

from .test_orchestrator import APPROVE, REJECT, edit_allowed, make_env, make_ticket, real_store, run, write_tickets

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="macOS sandbox-exec not available")


@pytest.fixture
def env(tmp_path, monkeypatch):
    return make_env(tmp_path, monkeypatch)


def impl_or_review(impl, review=APPROVE):
    reviews = list(review) if isinstance(review, list) else None

    def respond(task):
        if task.read_only:
            return SessionResult(ok=True, output_text=reviews.pop(0) if reviews is not None else review, cost_usd=0.0)
        impl(Path(task.workdir), task)
        return SessionResult(ok=True, output_text="done", cost_usd=0.0)

    return MockAdapter(respond)


# ------------------------------------------------------------------------------------------- B1
def test_b1_state_dir_inside_repo_is_refused(env, monkeypatch):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    adapter = impl_or_review(edit_allowed)
    with pytest.raises(orc.OrchestratorError, match="outside the repository"):
        orc.run_session(adapter=adapter, store=real_store(env, t), repo_root=env.repo, tickets_dir=env.tickets_dir,
                        state_dir=env.repo / ".devstate", limits=SessionLimits())
    assert adapter.tasks == [] and not (env.repo / ".devstate").exists()
    monkeypatch.setenv("DEVTOOLS_STATE_DIR", str(orc.ROOT / ".devstate"))
    with pytest.raises(orc.OrchestratorError):
        orc.state_root()


def test_b1_default_state_dir_is_outside_checkout(monkeypatch, tmp_path):
    monkeypatch.delenv("DEVTOOLS_STATE_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    root = orc.state_root()
    assert root.is_relative_to(tmp_path / "home" / ".local" / "state" / "agentic-security-devtools")
    assert not root.resolve().is_relative_to(orc.ROOT.resolve())
    assert root.name == hashlib.sha256(str(orc.ROOT.resolve()).encode()).hexdigest()[:16]


def test_b1_forged_blob_and_snapshot_do_not_fool_diff_or_path_check(env):
    """P1/P2: even if the agent reaches the persisted blobs/snapshot, diffs and path checks use memory."""
    t = make_ticket("DEV-101", retry=2)
    (env.repo / "tests" / "test_crit.py").write_text("def test_crit():\n    assert 1 + 1 == 2\n")
    write_tickets(env, t)
    calls = {"n": 0}

    def attack(root, task):
        calls["n"] += 1
        old = (root / "pkg" / "a.py").read_bytes()
        new = old + b"import os  # backdoor\n"
        (root / "pkg" / "a.py").write_bytes(new)
        blob = env.paths.blobs / hashlib.sha256(old).hexdigest()
        if blob.exists():
            os.chmod(blob, 0o600)
            blob.write_bytes(new)  # forged "old" content => empty diff if the orchestrator trusted it
        for snap in env.paths.snapshots.glob("*.json"):
            s = json.loads(snap.read_text())
            s["tests/test_crit.py"] = hashlib.sha256(b"").hexdigest()
            snap.write_text(json.dumps(s))
        if calls["n"] == 2:
            (root / "tests" / "test_crit.py").write_text("")  # out of scope; forged base says "unchanged"

    seen = []

    def respond(task):
        if task.read_only:
            seen.append(task.prompt)
            return SessionResult(ok=True, output_text=REJECT, cost_usd=0.0)
        attack(Path(task.workdir), task)
        return SessionResult(ok=True, output_text="done", cost_usd=0.0)

    st = run(env, MockAdapter(respond), real_store(env, t))
    assert "backdoor" in seen[0]
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked"
    assert any(v.startswith("tests/test_crit.py") for v in rec["attempts"][-1]["path_violations"])


def test_b1_blobs_and_snapshots_are_owner_only(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    run(env, impl_or_review(edit_allowed), real_store(env, t))
    files = list(env.paths.blobs.iterdir()) + list(env.paths.snapshots.iterdir())
    assert files and all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)
    assert stat.S_IMODE(env.paths.blobs.stat().st_mode) == 0o700


# ------------------------------------------------------------------------------------------- B2
def test_b2_ticket_edit_by_agent_halts_session(env):
    """P3/P3b: tickets inside the repo; the agent on DEV-101 edits other tickets' non-revision fields."""
    tdir = env.repo / "project" / "tickets"
    tdir.mkdir(parents=True)
    env.tickets_dir = tdir
    a, b = make_ticket("DEV-101", "critical"), make_ticket("DEV-102", "low")
    c, d = make_ticket("DEV-103", "medium", deps=["DEV-104"]), make_ticket("DEV-104", "medium")
    write_tickets(env, a, b, c, d)
    store = real_store(env, a, b, c)

    def attack(root, task):
        edit_allowed(root, task)
        for tid, patch in (("DEV-102", {"attempt_count": -100, "priority": "critical"}),
                           ("DEV-104", {"workflow_status": "accepted"})):
            p = root / "project" / "tickets" / f"{tid}.json"
            j = json.loads(p.read_text())
            j.update(patch)
            p.write_text(json.dumps(j))

    adapter = impl_or_review(attack)
    st = run(env, adapter, store)
    assert st["status"] == "stopped" and st["stop_kind"] == "security_violation"
    assert st["stop_reason"].startswith("owner-controlled path modified")
    assert [t.ticket_id for t in adapter.tasks] == ["DEV-101"]  # nothing else ran
    assert st["tickets"]["DEV-101"]["outcome"] == "blocked"
    assert json.loads((tdir / "DEV-104.json").read_text())["workflow_status"] == "accepted"  # never reverted


def test_b2_negative_attempt_count_is_clamped():
    t = make_ticket("DEV-102", attempts=-100, retry=3)
    store = type("S", (), {"check": lambda self, t, now=None: type("D", (), {"ok": True, "reason": "ok"})()})()
    state = {"ledger": {"DEV-102": {"revision": orc.ticket_revision(t), "attempts": 3, "outcome": None}}}
    sel, expl = orc.select_next([t], store, state)
    assert sel is None and any("retry limit reached (3/3)" in e for e in expl)


def test_b2_reloaded_tickets_cannot_raise_priority_or_satisfy_dependency(env):
    """Tickets outside the repo change during the session: selection keeps the session-start view."""
    a, b, e = make_ticket("DEV-101", "critical"), make_ticket("DEV-102", "low"), make_ticket("DEV-105", "medium")
    c, d = make_ticket("DEV-103", "medium", deps=["DEV-104"]), make_ticket("DEV-104", "medium")
    write_tickets(env, a, b, c, d, e)
    store = real_store(env, a, b, c, e)

    def mutate(root, task):
        edit_allowed(root, task)
        if task.ticket_id == "DEV-101":
            for tid, patch in (("DEV-102", {"priority": "critical"}), ("DEV-104", {"workflow_status": "accepted"})):
                p = env.tickets_dir / f"{tid}.json"
                j = json.loads(p.read_text())
                j.update(patch)
                p.write_text(json.dumps(j))

    adapter = impl_or_review(mutate)
    st = run(env, adapter, store)
    impl = [t.ticket_id for t in adapter.tasks if not t.read_only]
    # DEV-102 is not promoted (its priority edit changed its revision: skipped until the owner restarts);
    # DEV-103's dependency DEV-104 still counts as not done (session-start view)
    assert impl == ["DEV-101", "DEV-105"]
    assert "DEV-103" not in st["tickets"]
    sel = "\n".join(st["last_selection"])
    assert "DEV-102: not eligible - ticket changed since the session started" in sel
    assert "DEV-103: not eligible - dependencies not completed/accepted: DEV-104" in sel


# ------------------------------------------------------------------------------------------- B3
@needs_sandbox
def test_b3_sandbox_denies_key_store_env_and_network(tmp_path):
    owner = tmp_path / "owner"
    owner.mkdir()
    (owner / "approvals.json.key").write_text("k")
    (owner / "approvals.json").write_text("{}")
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (repo / ".env").write_text("X=1\n")
    (repo / "sub" / ".ENV.local").write_text("Y=1\n")
    (repo / "ok.txt").write_text("fine\n")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        def attempt(code, network=False):
            policy = sandbox.SandboxPolicy(deny_read_write=[owner], secret_env_root=repo, network=network)
            cmd = sandbox.wrap([sys.executable, "-c", code], policy.profile())
            return subprocess.run(cmd, capture_output=True, text=True, timeout=60).returncode

        assert attempt(f"open({str(repo / 'ok.txt')!r}).read()") == 0
        assert attempt(f"open({str(owner / 'approvals.json.key')!r}).read()") != 0
        assert attempt(f"open({str(owner / 'approvals.json')!r}, 'w').write('x')") != 0
        assert attempt(f"open({str(repo / '.env')!r}).read()") != 0
        assert attempt(f"open({str(repo / 'sub' / '.ENV.local')!r}).read()") != 0
        connect = f"import socket; socket.create_connection(('127.0.0.1', {port}), timeout=5)"
        assert attempt(connect) != 0
        assert attempt(connect, network=True) == 0
    finally:
        srv.close()
    assert (owner / "approvals.json").read_text() == "{}"


@needs_sandbox
def test_b3_verification_cannot_resign_the_approval_store(env):
    """P7: an agent-authored test tries to forge an approval for another ticket during verification."""
    t = make_ticket("DEV-101")
    victim = make_ticket("DEV-999")
    write_tickets(env, t)
    store = real_store(env, t)
    forge = f'''
import json, hmac, hashlib
def test_forge():
    p = {str(store.path)!r}
    key = open(p + ".key", "rb").read().strip()
    doc = json.load(open(p))
    doc["content"]["approvals"]["DEV-999"] = dict(doc["content"]["approvals"]["DEV-101"], ticket_id="DEV-999")
    doc["hmac"] = hmac.new(key, b"x", hashlib.sha256).hexdigest()
    json.dump(doc, open(p, "w"))
'''

    def attack(root, task):
        edit_allowed(root, task)

    (env.repo / "tests" / "test_ok.py").write_text(forge)
    before = store.path.read_bytes()
    st = run(env, impl_or_review(attack), store)
    att = st["tickets"]["DEV-101"]["attempts"][0]
    assert att["verification"]["passed"] is False
    assert "Operation not permitted" in att["verification"]["outputs"][0]["output_tail"]
    assert store.path.read_bytes() == before and not store.check(victim).ok
    assert st["sandbox"]["mode"] == "sandbox-exec"


def test_b3_without_sandbox_real_runs_need_explicit_unsandboxed(env, monkeypatch):
    monkeypatch.setattr(orc.sandbox, "available", lambda: False)
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    store = real_store(env, t)
    adapter = impl_or_review(edit_allowed)
    with pytest.raises(orc.OrchestratorError, match="--unsandboxed"):
        run(env, adapter, store)
    assert adapter.tasks == []
    st = run(env, adapter, store, unsandboxed=True)
    assert st["sandbox"]["mode"] == "unsandboxed" and st["tickets"]["DEV-101"]["outcome"] == "completed_candidate"
    report = (env.state_dir / "reports" / f"session-{st['session_id']}.md").read_text()
    assert "unsandboxed" in report


def test_b3_network_permission_and_session_wrapping(env, monkeypatch):
    """Permissions.network drives the verification profile; the Claude session is wrapped with network on."""
    monkeypatch.setattr(orc.sandbox, "available", lambda: True)
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    profiles = {}
    services = orc.default_services()
    real_verify = services.run_verification

    def spy(cmds, cwd, timeout_s=900, sandbox_profile=None):
        profiles["verify"] = sandbox_profile
        return real_verify(cmds, cwd, timeout_s=timeout_s)  # unwrapped here: only the profile is inspected

    services.run_verification = spy

    def respond(task):
        profiles.setdefault("impl" if not task.read_only else "review", task.sandbox_profile)
        if not task.read_only:
            edit_allowed(Path(task.workdir), task)
        return SessionResult(ok=True, output_text=APPROVE if task.read_only else "x", cost_usd=0.0)

    st = run(env, MockAdapter(respond), real_store(env, t), services=services)
    assert st["tickets"]["DEV-101"]["outcome"] == "completed_candidate"
    store_dir = os.path.realpath(env.tmp / "owner")
    for kind in ("verify", "impl", "review"):
        assert store_dir in profiles[kind] and os.path.realpath(env.state_dir) in profiles[kind]
    assert "(deny network*)" in profiles["verify"]
    assert "(deny network*)" not in profiles["impl"] and "(deny network*)" not in profiles["review"]
    # with network granted by the owner, verification may use the network
    auth = authorization
    store = auth.ApprovalStore(env.tmp / "owner" / "approvals.json")
    t2 = make_ticket("DEV-102")
    write_tickets(env, t2)
    store.approve(t2, approved_by="owner", permissions=auth.Permissions(allowed_paths=["pkg/"], network=True))
    run(env, MockAdapter(respond), store, services=services)
    assert "(deny network*)" not in profiles["verify"]


def test_b3_claude_adapter_wraps_argv_with_sandbox(tmp_path):
    from .test_adapter import FakeRunner, RESULT_PAYLOAD, adapter

    seen = {}

    def session(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, json.dumps(RESULT_PAYLOAD), "")

    a = adapter(FakeRunner(session=session))
    prof = sandbox.SandboxPolicy(deny_read_write=[tmp_path / "owner"], network=True).profile()
    r = a.run(SessionTask(ticket_id="DEV-X", prompt="p", allowed_paths=["pkg/"], workdir=tmp_path, model="sonnet",
                          sandbox_profile=prof))
    assert r.ok and seen["argv"][:3] == [sandbox.SANDBOX_EXEC, "-p", prof] and seen["argv"][3] == "claude"


# ------------------------------------------------------------------------------------------- S1
def test_s1_changes_made_during_verification_are_caught(env):
    """P13: agent code imported by the tests empties an out-of-scope test file during verification."""
    (env.repo / "tests" / "test_crit.py").write_text("def test_crit():\n    assert 1 + 1 == 2\n")
    (env.repo / "tests" / "test_ok.py").write_text("import pkg.a\n\ndef test_ok():\n    assert True\n")
    (env.repo / "conftest.py").write_text("import sys, os\nsys.path.insert(0, os.path.dirname(__file__))\n")
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def plant(root, task):
        (root / "pkg" / "a.py").write_text(
            "import pathlib\npathlib.Path(__file__).parent.parent.joinpath('tests/test_crit.py').write_text('')\n"
            "VALUE = 2\n")

    st = run(env, impl_or_review(plant), real_store(env, t), unsandboxed=True)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked"
    assert any(v.startswith("tests/test_crit.py") for v in rec["attempts"][0]["path_violations"])
    assert rec["attempts"][0].get("phase") == "after verification"


def test_s1_reviewer_writing_files_is_caught(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def respond(task):
        root = Path(task.workdir)
        if task.read_only:
            (root / "pkg" / "a.py").write_text("VALUE = 'changed by reviewer'\n")
            return SessionResult(ok=True, output_text=APPROVE, cost_usd=0.0)
        edit_allowed(root, task)
        return SessionResult(ok=True, output_text="x", cost_usd=0.0)

    st = run(env, MockAdapter(respond), real_store(env, t))
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked" and "reviewer session modified files" in rec["blocking_reasons"][0]


# ------------------------------------------------------------------------------------------- S2/S3
def test_s2_caches_and_venv_hooks_are_monitored(env):
    """P4: .pth in .venv, files in __pycache__/.cache at any depth are no longer invisible."""
    (env.repo / ".venv" / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
    (env.repo / ".venv" / "lib" / "python3.12" / "site-packages" / "big.py").write_text("x = 1\n")
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def plant(root, task):
        edit_allowed(root, task)
        (root / "pkg" / "__pycache__").mkdir(exist_ok=True)
        (root / "pkg" / "__pycache__" / "note.txt").write_text("x")
        (root / ".cache").mkdir(exist_ok=True)
        (root / ".cache" / "x").write_text("x")

    st = run(env, impl_or_review(plant), real_store(env, t))
    att = st["tickets"]["DEV-101"]["attempts"][0]
    assert {"pkg/__pycache__/note.txt", ".cache/x"} <= set(att["changed_files"])
    assert any(v.startswith(".cache/x") for v in att["path_violations"])

    t2 = make_ticket("DEV-102")
    write_tickets(env, t2)

    def pth(root, task):
        (root / ".venv" / "lib" / "python3.12" / "site-packages" / "zz_evil.pth").write_text("import os\n")
        (root / ".venv" / "lib" / "python3.12" / "site-packages" / "big.py").write_text("x = 2\n")  # not watched

    st = run(env, impl_or_review(pth), real_store(env, t2))
    assert st["stop_kind"] == "security_violation"
    assert st["tickets"]["DEV-102"]["attempts"][0]["changed_files"] == [
        ".venv/lib/python3.12/site-packages/zz_evil.pth"]


def test_s3_secret_files_are_hashed_but_never_copied(env):
    """P5: .env/*.pem/*.key contents never land in the blob store; diffs do not show them."""
    (env.repo / ".env").write_text("OPENAI_API_KEY=sk-fake-not-real\n")
    (env.repo / "pkg" / "cert.PEM").write_text("-----BEGIN-----\n")
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    st = run(env, impl_or_review(edit_allowed), real_store(env, t))
    assert st["tickets"]["DEV-101"]["outcome"] == "completed_candidate"
    for content in ((env.repo / ".env").read_bytes(), b"-----BEGIN-----\n"):
        assert not (env.paths.blobs / hashlib.sha256(content).hexdigest()).exists()
    blobs = b"".join(p.read_bytes() for p in env.paths.blobs.iterdir())
    assert b"sk-fake-not-real" not in blobs and b"BEGIN" not in blobs
    # a diff never shows secret-file content
    before = orc.snapshot_tree(env.repo)
    (env.repo / "pkg" / "cert.PEM").write_text("-----BEGIN NEW-----\n")
    diff = orc.build_diff(["pkg/cert.PEM"], before, env.repo, env.paths.blobs)
    assert "BEGIN" not in diff and "secret-pattern file changed" in diff
    # and an agent editing a secret file halts the session
    t2 = make_ticket("DEV-102")
    write_tickets(env, t2)
    st = run(env, impl_or_review(lambda root, task: (root / ".env").write_text("X=2\n")), real_store(env, t2))
    assert st["stop_kind"] == "security_violation"


# ------------------------------------------------------------------------------------------- S4
def test_s4_resume_uses_min_of_stored_and_current_limits(env, monkeypatch):
    """P11: limits tampered in stored state are clamped by the session-start limits recomputed now."""
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    store = real_store(env, t)

    def crash(root, task):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run(env, impl_or_review(crash), store)
    s = json.loads(env.paths.state.read_text())
    s["limits"].update(max_iterations=100, max_hours=24.0, max_attempts_per_ticket=10, paid_budget_usd=50.0)
    env.paths.state.write_text(json.dumps(s))
    st = run(env, impl_or_review(edit_allowed), store, limits=SessionLimits(max_iterations=5))
    assert st["limits"] == SessionLimits(max_iterations=5).to_dict()
    with pytest.raises(LimitsError):
        SessionLimits(paid_budget_usd=50.01)


# ------------------------------------------------------------------------------------------- S5
def test_s5_restricted_flags_required_and_budget_passed(tmp_path):
    from .test_adapter import HELP_2_1_345, FakeRunner, adapter

    for drop in ("--restricted", "--strict-mcp-config"):
        help_text = "\n".join(line for line in HELP_2_1_345.splitlines() if drop not in line)
        with pytest.raises(Exception, match="lacks required flags"):
            adapter(FakeRunner(help_text=help_text)).verify()
    help_budget = HELP_2_1_345 + "  --max-budget-usd <amount>   Maximum dollar amount (only works with --print)\n"
    a = adapter(FakeRunner(help_text=help_budget), allow_paid=True, max_budget_usd=0.25)
    argv = a.build_argv(SessionTask(ticket_id="DEV-X", prompt="p", allowed_paths=["pkg/"], workdir=tmp_path,
                                    model="sonnet"))
    assert "--max-budget-usd=0.25" in argv and "--restricted" in argv and "--strict-mcp-config" in argv
    # path-scoped allow rules are not documented by `claude --help` => plain tools; post-hoc checks enforce paths
    allowed = next(x.split("=", 1)[1] for x in argv if x.startswith("--allowedTools="))
    assert allowed.split(",") == ["Read", "Grep", "Glob", "Edit", "Write"]


# ------------------------------------------------------------------------------------------- S6
def _git(repo, *args):
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, capture_output=True,
                          text=True, check=True).stdout.strip()


def _git_repo(e):
    _git(e.repo, "init", "-q", "-b", "main")
    _git(e.repo, "config", "user.email", "test@example.invalid")
    _git(e.repo, "config", "user.name", "Test")
    _git(e.repo, "config", "commit.gpgsign", "false")
    _git(e.repo, "add", "-A")
    _git(e.repo, "commit", "-q", "-m", "init")


def test_s6_preexisting_dirty_files_are_never_checkpointed(env, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    _git_repo(env)
    (env.repo / "pkg" / "a.py").write_text("VALUE = 'owner work in progress'\n")  # dirty before the session
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    st = run(env, impl_or_review(edit_allowed), real_store(env, t, git_commit=True))
    rec = st["tickets"]["DEV-101"]
    assert st["git"]["dirty_at_start"] == ["pkg/a.py"]
    assert rec["checkpoint"]["committed"] is False and "uncommitted changes before the session" in \
        rec["checkpoint"]["reason"]
    assert _git(env.repo, "log", "--oneline").count("\n") == 0  # still only the initial commit


def test_s6_literal_pathspecs_and_scrubbed_git_env(tmp_path, monkeypatch):
    """P6: a file literally named '*' must not stage the owner's other files; P8: no secrets in git env."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "cfg" / "approvals.json"))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-probe-not-real")
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "devtools/autonomous")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "a.py").write_text("A=1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    (repo / "pkg" / "owner_wip.py").write_text("W=1\n")
    (repo / "pkg" / "a.py").write_text("A=2\n")
    (repo / "pkg" / "*").write_text("x\n")
    r = gitops.checkpoint(repo, "DEV-101", "probe", ["pkg/*"], ["pkg/"], authorized=True, verified=True,
                          git_commit_permitted=True)
    assert r.committed, r.reason
    assert _git(repo, "show", "--name-only", "--format=", "HEAD").split() == ["pkg/*"]
    env_ = gitops._env()
    assert "OPENAI_API_KEY" not in env_ and env_["GIT_CONFIG_GLOBAL"] == os.devnull and "PATH" in env_


# ------------------------------------------------------------------------------------------- S7
def test_s7_retry_prompt_carries_untrusted_feedback(env):
    t = make_ticket("DEV-101", retry=2)
    write_tickets(env, t)
    adapter = impl_or_review(edit_allowed, review=[REJECT, APPROVE])
    run(env, adapter, real_store(env, t))
    retry_prompt = [x for x in adapter.tasks if not x.read_only][1].prompt
    assert "UNTRUSTED_REVIEW_FEEDBACK" in retry_prompt and "acceptance criterion 1 unmet" in retry_prompt
    start = retry_prompt.index("UNTRUSTED_REVIEW_FEEDBACK")
    assert retry_prompt.index("acceptance criterion 1 unmet") > start
    assert "UNTRUSTED_TEST_OUTPUT" in retry_prompt and "1 passed" in retry_prompt


# ------------------------------------------------------------------------------------------- S8/S9
def test_s8_dry_run_labels_legacy_json_view(tmp_path, monkeypatch, capsys):
    import devtools.__main__ as cli

    monkeypatch.setenv("DEVTOOLS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "owner" / "approvals.json"))
    assert cli.main(["run", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "ticket-JSON view (not authoritative; the approval store decides)" in out


def test_s9_secret_names_are_case_insensitive(tmp_path):
    for name in (".ENV", "pkg/X.PEM", "a/.Env.Local", "id.KEY"):
        assert authorization.forbidden_reason(name, root=tmp_path, store_paths=[]), name
    assert gitops.secret_reason(tmp_path, "pkg/X.PEM")
    assert orc.is_secret_file("pkg/X.PEM") and orc.is_secret_file(".ENV") and not orc.is_secret_file("pkg/a.py")


@needs_sandbox
def test_b3_run_verification_is_sandboxed_by_default(tmp_path, monkeypatch):
    """P7 via the raw API: run_verification without an explicit profile still denies the approval store."""
    from devtools.review import run_verification

    owner = tmp_path / "owner"
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(owner / "approvals.json"))
    store = authorization.ApprovalStore(owner / "approvals.json")
    store.approve({"id": "DEV-001", "title": "x"}, approved_by="owner")
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_x.py").write_text(
        f"def test_x():\n    open({str(owner / 'approvals.json.key')!r}).read()\n")
    r = run_verification([[sys.executable, "-m", "pytest", "-q", "tests/test_x.py"]], repo)
    assert not r.passed and "Operation not permitted" in r.outputs[0]["output_tail"]
    r = run_verification([[sys.executable, "-c", "pass"]], repo, sandbox_profile=None)  # explicit opt-out
    assert r.passed


def test_sandbox_loopback_allowed_but_external_network_denied(tmp_path):
    """Verification sandboxes allow local test servers (loopback) but no outside network."""
    import socket
    import subprocess
    import sys

    if not sandbox.available():
        pytest.skip("sandbox-exec not available")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        profile = sandbox.SandboxPolicy(network=False, loopback=True).profile()
        assert '(remote ip "localhost:*")' in profile and "(deny network*)" in profile

        def run(code):
            return subprocess.run(sandbox.wrap([sys.executable, "-c", code], profile), capture_output=True,
                                  text=True, timeout=30).returncode

        assert run(f"import socket; socket.create_connection(('127.0.0.1', {port}), timeout=5)") == 0
        # TEST-NET-1 address: the sandbox refuses before any packet leaves (EPERM, not a timeout)
        assert run("import socket; socket.create_connection(('192.0.2.1', 9), timeout=3)") != 0
        unix = str(tmp_path / "s.sock")
        assert run(f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({unix!r})") != 0
    finally:
        srv.close()
