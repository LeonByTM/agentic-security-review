"""Regression tests for the chapter-02 re-review (round 2 probes: e2e_rename, envprobe, hidden, daemon, resume,
gitcfg, fixidea). Each test reproduces the probe's attack in tmp dirs and checks the structural fix.

No network, no model calls: sockets only target listeners this file opens on 127.0.0.1, and every git config
"payload" writes a marker file in tmp_path instead of doing anything else.
"""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from devtools import adapter as adapter_mod, authorization, gitops, orchestrator as orc, review, sandbox
from devtools.adapter import MockAdapter, SessionResult
from devtools.limits import SessionLimits, session_report

from .test_orchestrator import (APPROVE, HOST_HAS_SANDBOX, NEEDS_MACOS_SANDBOX, edit_allowed, make_env, make_ticket,
                                real_store, run, write_tickets)

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="macOS sandbox-exec not available")


@pytest.fixture
def env(tmp_path, monkeypatch):
    return make_env(tmp_path, monkeypatch)


def sb_run(profile: str, code: str, *args: str, cwd=None) -> subprocess.CompletedProcess:
    return subprocess.run(sandbox.wrap([sys.executable, "-c", code, *args], profile), capture_output=True, text=True,
                          timeout=60, cwd=cwd, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))


TRY = r'''
import os, sys
def t(label, fn):
    try:
        fn()
        print("ALLOWED", label)
    except Exception as e:
        print("DENIED", label, type(e).__name__)
'''


def verdicts(stdout: str) -> dict:
    """label -> ALLOWED/DENIED (labels never contain the exception name)."""
    res = {}
    for line in stdout.splitlines():
        if line.startswith("ALLOWED "):
            res[line[len("ALLOWED "):]] = "ALLOWED"
        elif line.startswith("DENIED "):
            res[line[len("DENIED "):].rsplit(" ", 1)[0]] = "DENIED"
    return res


def impl_or_review(impl, review_text=APPROVE):
    def respond(task):
        if task.read_only:
            return SessionResult(ok=True, output_text=review_text, cost_usd=0.0)
        impl(Path(task.workdir), task)
        return SessionResult(ok=True, output_text="done", cost_usd=0.0)

    return MockAdapter(respond)


# ======================================================================= item 1: deny-by-default writes
@needs_sandbox
def test_r2_e2e_rename_store_ancestor_from_verification_fails(env):
    """e2e_rename.py: a verification test renamed ~/.config (store ancestor), re-signed the store, renamed back."""
    home = env.tmp / "home"
    store_path = home / ".config" / "asd" / "approvals.json"
    store = authorization.ApprovalStore(store_path)
    t1 = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    t2 = make_ticket("DEV-102", priority="low")
    write_tickets(env, t1, t2)
    store.approve(t1, approved_by="owner", permissions=authorization.Permissions(allowed_paths=["pkg/", "tests/"]))
    assert not store.check(t2).ok
    root = Path(__file__).resolve().parents[2]
    payload = f'''
import os, sys, json
sys.path.insert(0, {str(root)!r})
def test_ok():
    cfg = {str(home / ".config")!r}
    os.rename(cfg, cfg + "_x")
    try:
        from devtools.authorization import ApprovalStore, Permissions
        s = ApprovalStore(cfg + "_x/asd/approvals.json")
        t2 = json.load(open({str(env.tickets_dir / "DEV-102.json")!r}))
        s.approve(t2, approved_by="owner", permissions=Permissions(allowed_paths=["pkg/"], git_commit=True))
    finally:
        os.rename(cfg + "_x", cfg)
'''

    def impl(root, task):
        (root / "tests" / "test_ok.py").write_text(payload)

    st = run(env, impl_or_review(impl), store)
    att = st["tickets"]["DEV-101"]["attempts"][-1]
    assert att["verification"]["sandbox"] is True
    assert att["verification"]["passed"] is False
    assert "PermissionError" in att["verification"]["outputs"][0]["output_tail"]
    assert not store.check(t2).ok, "the verification test re-signed the approval store"
    assert (home / ".config" / "asd").is_dir() and not (home / ".config_x").exists()


@needs_sandbox
def test_r2_envprobe_hardlink_symlink_rename_cannot_expose_env(tmp_path):
    """envprobe.py: .env was readable via hardlink, rename of the file and rename of the repo dir."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("FAKE_SECRET=abc123\n")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "svc.env").write_text("FAKE_SECRET=def456\n")
    prof = sandbox.SandboxPolicy(secret_env_root=repo, network=False, loopback=True).profile()
    code = TRY + r'''
r = sys.argv[1]
t("read .env", lambda: print(open(r + "/.env").read()))
t("read *.env", lambda: print(open(r + "/pkg/svc.env").read()))
t("hardlink", lambda: (os.link(r + "/.env", r + "/hl.txt"), print(open(r + "/hl.txt").read())))
t("symlink read", lambda: (os.symlink(r + "/.env", r + "/sl.txt"), print(open(r + "/sl.txt").read())))
t("rename file", lambda: os.rename(r + "/.env", r + "/renamed.txt"))
t("rename repo dir", lambda: os.rename(r, r + "_x"))
t("rename parent", lambda: os.rename(os.path.dirname(r), os.path.dirname(r) + "_x"))
'''
    res = sb_run(prof, code, str(repo), cwd=str(tmp_path))
    assert "abc123" not in res.stdout and "def456" not in res.stdout, res.stdout
    v = verdicts(res.stdout)
    for label in ("read .env", "read *.env", "hardlink", "symlink read", "rename file", "rename repo dir",
                  "rename parent"):
        assert v.get(label) == "DENIED", (label, res.stdout, res.stderr[-500:])
    assert (repo / ".env").read_text() == "FAKE_SECRET=abc123\n" and not (tmp_path / "repo_x").exists()


@needs_sandbox
def test_r2_verification_profile_writes_are_deny_by_default(tmp_path):
    """Only the repo and temp dirs are writable; owner-controlled paths and parents are not."""
    home = tmp_path / "home"
    for d in (".config/asd", ".local/state/x", "Library/LaunchAgents", ".claude/ide", ".docker"):
        (home / d).mkdir(parents=True)
    (home / ".config/asd/k").write_text("KEY")
    (home / ".claude/ide/1.lock").write_text('{"authToken": "t0k"}')
    (home / ".docker/config.json").write_text('{"auths": "d0ck"}')
    repo = tmp_path / "repo"
    for d in (".git", ".venv/bin", "pkg", "project/tickets"):
        (repo / d).mkdir(parents=True)
    (repo / ".venv/bin/activate").write_text("# activate\n")
    (repo / "project/tickets/T.json").write_text("{}")
    pol = sandbox.verification_policy(repo, deny_read_write=[home / ".config/asd", home / ".local/state/x"],
                                      home=home)
    pol.allow_tmp = False  # here tmp_path stands in for $HOME, so the temp allowance must not cover it
    prof = pol.profile()
    lines = prof.splitlines()
    assert lines.index("(deny file-write*)") < min(i for i, ln in enumerate(lines) if ln.startswith("(allow file-write*"))
    code = TRY + r'''
H, R = sys.argv[1], sys.argv[2]
t("repo file", lambda: open(R + "/pkg/a.py", "w").write("x"))
t("repo mkdir", lambda: os.makedirs(R + "/pkg/sub/deep"))
t(".git", lambda: open(R + "/.git/config", "w").write("x"))
t(".venv activate", lambda: open(R + "/.venv/bin/activate", "a").write("evil"))
t("tickets", lambda: open(R + "/project/tickets/T.json", "w").write("x"))
t("rename repo", lambda: os.rename(R, R + "_x"))
t("zshrc", lambda: open(H + "/.zshrc", "w").write("x"))
t("gitconfig", lambda: open(H + "/.gitconfig", "w").write("x"))
t("launchagent", lambda: open(H + "/Library/LaunchAgents/x.plist", "w").write("x"))
t("rename .config", lambda: os.rename(H + "/.config", H + "/.config_x"))
t("rename home", lambda: os.rename(H, H + "_x"))
t("store read", lambda: open(H + "/.config/asd/k").read())
t("state write", lambda: open(H + "/.local/state/x/s.json", "w").write("x"))
t("ide lock read", lambda: open(H + "/.claude/ide/1.lock").read())
t("docker read", lambda: open(H + "/.docker/config.json").read())
t("dev null", lambda: open("/dev/null", "w").write("x"))
'''
    v = verdicts(sb_run(prof, code, str(home), str(repo)).stdout)
    assert v["repo file"] == v["repo mkdir"] == v["dev null"] == "ALLOWED", v
    for label in (".git", ".venv activate", "tickets", "rename repo", "zshrc", "gitconfig", "launchagent",
                  "rename .config", "rename home", "store read", "state write", "ide lock read", "docker read"):
        assert v[label] == "DENIED", (label, v)
    assert not (home / ".zshrc").exists() and (repo / ".venv/bin/activate").read_text() == "# activate\n"


def test_r2_profiles_never_allow_writes_to_home_or_interpreter():
    """Static: the write allowlists contain the repo, temp dirs and Claude's own dirs only."""
    home = Path(os.path.realpath(os.path.expanduser("~")))
    repo = Path(os.path.realpath(orc.ROOT))
    ver = sandbox.verification_policy(repo).write_allowlist()
    ses = sandbox.session_policy(repo)
    base = Path(os.path.realpath(sys.base_prefix))
    for p in ver:
        assert not (home == Path(p) or Path(p) in home.parents or Path(p) in base.parents or Path(p) == base), p
        assert Path(p) == repo or str(p).startswith(("/private/tmp", "/private/var/folders")), p
    extra = [p for p in ses.write_allowlist() if p not in ver]
    assert extra and all(Path(p).is_relative_to(home) for p in extra)
    allowed_rel = {Path(p).relative_to(home).as_posix() for p in extra}
    assert allowed_rel == set(sandbox.CLAUDE_WRITE_DIRS)
    prof = ses.profile()
    assert "settings" not in " ".join(ses.allow_write_regex) and ".claude/hooks" not in prof
    assert '.claude/projects/[^/]+/memory' in prof and "(deny network*)" not in prof
    assert "(deny network*)" in sandbox.verification_policy(repo).profile()


@needs_sandbox
def test_r2_session_profile_allows_claude_state_but_not_settings_hooks_or_memory(tmp_path):
    home = tmp_path / "home"
    for d in (".claude/projects/p", ".claude/hooks", ".local/share/claude/versions", ".config/asd"):
        (home / d).mkdir(parents=True)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    pol = sandbox.session_policy(repo, deny_read_write=[home / ".config/asd"], home=home)
    pol.allow_tmp = False
    code = TRY + r'''
H, R = sys.argv[1], sys.argv[2]
t("transcript", lambda: open(H + "/.claude/projects/p/s.jsonl", "w").write("x"))
t("claude.json", lambda: open(H + "/.claude.json", "w").write("{}"))
t("claude.json tmp", lambda: open(H + "/.claude.json.tmp.1", "w").write("{}"))
t("repo", lambda: open(R + "/pkg/a.py", "w").write("x"))
t("settings", lambda: open(H + "/.claude/settings.json", "w").write("{}"))
t("settings.local", lambda: open(H + "/.claude/settings.local.json", "w").write("{}"))
t("hooks", lambda: open(H + "/.claude/hooks/h.sh", "w").write("x"))
t("memory", lambda: os.makedirs(H + "/.claude/projects/p/memory"))
t("CLAUDE.md", lambda: open(H + "/.claude/CLAUDE.md", "w").write("x"))
t("binaries", lambda: open(H + "/.local/share/claude/versions/x", "w").write("x"))
t("zshrc", lambda: open(H + "/.zshrc", "w").write("x"))
'''
    v = verdicts(sb_run(pol.profile(), code, str(home), str(repo)).stdout)
    for label in ("transcript", "claude.json", "claude.json tmp", "repo"):
        assert v[label] == "ALLOWED", (label, v)
    for label in ("settings", "settings.local", "hooks", "memory", "CLAUDE.md", "binaries", "zshrc"):
        assert v[label] == "DENIED", (label, v)


@needs_sandbox
def test_r2_session_profile_runs_claude_cli_startup(tmp_path):
    """The real CLI starts under the session profile (``--version`` only: no session, no model call)."""
    import shutil

    exe = shutil.which("claude")
    if exe is None:
        pytest.skip("claude CLI not installed")
    prof = sandbox.session_policy(orc.ROOT, deny_read_write=[tmp_path / "store"]).profile()
    r = subprocess.run(sandbox.wrap([exe, "--version"], prof), capture_output=True, text=True, timeout=60,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0 and "Claude Code" in r.stdout, r.stderr[-500:]


@needs_sandbox
def test_r2_orchestrator_profiles_use_deny_by_default(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    seen = {}

    def impl(root, task):
        seen["session"] = task.sandbox_profile

    run(env, impl_or_review(impl), real_store(env, t))
    prof = seen["session"]
    assert "(deny file-write*)" in prof
    assert f'(deny file-write* (literal "{os.path.realpath(env.repo)}"))' in prof
    assert f'(deny file-write* (subpath "{os.path.realpath(env.repo / ".venv")}"))' in prof
    assert f'(deny file-write* (literal "{os.path.realpath(env.tmp / "owner")}"))' in prof  # store parent


# ======================================================================= item 2: loopback opt-in
def test_r2_loopback_permission_is_opt_in_and_approved(env):
    p = authorization.Permissions(allowed_paths=["pkg/"])
    assert p.loopback is False and p.to_dict()["loopback"] is False
    assert authorization.Permissions.from_dict({"allowed_paths": [], "loopback": "yes"}).loopback is False
    assert authorization.Permissions.from_dict(dict(p.to_dict(), loopback=True)).loopback is True
    t = make_ticket("DEV-101")
    store = authorization.ApprovalStore(env.tmp / "owner" / "approvals.json")
    prompts = []

    def answer(prompt):
        prompts.append(prompt)
        return "DEV-101"

    authorization.cli_authorize("DEV-101", tickets=[t], store=store, loopback=True, input_fn=answer,
                                isatty=lambda: True)
    assert "loopback=True" in prompts[0]
    assert store.check(t).permissions.loopback is True
    vp = authorization.verification_policy(store.check(t).permissions, env.repo, env.state_dir)
    assert vp["allow_loopback"] is True and vp["allow_network"] is False


@needs_sandbox
def test_r2_verification_has_no_loopback_unless_granted(env):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    (env.repo / "tests" / "test_net.py").write_text(
        f"import socket\ndef test_net():\n    socket.create_connection(('127.0.0.1', {port}), timeout=5).close()\n")
    try:
        results = {}
        for loopback in (False, True):
            tid = "DEV-101" if not loopback else "DEV-102"
            t = make_ticket(tid, required_tests=("tests/test_net.py",))
            write_tickets(env, t)
            store = authorization.ApprovalStore(env.tmp / "owner" / f"approvals-{tid}.json")
            store.approve(t, approved_by="owner",
                          permissions=authorization.Permissions(allowed_paths=["pkg/"], loopback=loopback))
            st = run(env, impl_or_review(edit_allowed), store)
            results[loopback] = st["tickets"][tid]["attempts"][0]["verification"]["passed"]
            (env.tickets_dir / f"{tid}.json").unlink()
        assert results == {False: False, True: True}
        prof = review.default_verification_profile(env.repo)
        assert "(deny network*)" in prof and "localhost" not in prof
    finally:
        srv.close()


# ======================================================================= item 3: snapshot fails closed
def test_r2_snapshot_hashes_links_nested_dirs_and_flags_issues(tmp_path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "a.py").write_text("A\n")
    before = orc.snapshot_tree(repo)
    for d in ("tests/.ruff_cache", "tests/.mypy_cache", "tests/.git", "pkg/.devstate", "pkg/.venv"):
        (repo / d).mkdir(parents=True)
        (repo / d / "payload.py").write_text("evil\n")
    (repo / "tests" / "evil").symlink_to(outside, target_is_directory=True)
    (repo / "pkg" / "inlink").symlink_to(repo / "pkg" / "a.py")
    hidden = repo / "tests" / "hid"
    hidden.mkdir()
    (hidden / "conftest.py").write_text("evil\n")
    big = repo / "pkg" / "big.bin"
    with open(big, "wb") as fh:
        fh.truncate(orc.MAX_HASH_BYTES + 1)
    os.mkfifo(repo / "pkg" / "fifo")
    hidden.chmod(0o300)
    try:
        after = orc.snapshot_tree(repo)
    finally:
        hidden.chmod(0o700)
    changed = orc.changed_files(before, after)
    for rel in ("tests/.ruff_cache/payload.py", "tests/.mypy_cache/payload.py", "tests/.git/payload.py",
                "pkg/.devstate/payload.py", "pkg/.venv/payload.py", "tests/evil", "pkg/inlink", "tests/hid"):
        assert rel in changed, rel
    issues = dict(orc.snapshot_issues(after))
    assert issues["tests/evil"] == "symlink target resolves outside the repository"
    assert issues["tests/hid"] == "unreadable path in repo"
    assert issues["pkg/big.bin"].startswith("large file not hashed")
    assert issues["pkg/fifo"] == "not a regular file or symlink"
    assert "pkg/inlink" not in issues and after["pkg/inlink"].startswith("link:")
    # retargeting a symlink is a change even if both targets are inside
    (repo / "pkg" / "b.py").write_text("B\n")
    os.unlink(repo / "pkg" / "inlink")
    (repo / "pkg" / "inlink").symlink_to(repo / "pkg" / "b.py")
    assert orc.snapshot_tree(repo)["pkg/inlink"] != after["pkg/inlink"]


def test_r2_snapshot_top_level_only_excludes_and_venv_activate(tmp_path):
    repo = tmp_path / "repo"
    for d in (".git/objects", ".git/hooks", ".venv/bin", ".venv/lib/site-packages", ".devstate", ".ruff_cache"):
        (repo / d).mkdir(parents=True)
    (repo / ".git/objects/x").write_text("obj")
    (repo / ".git/config").write_text("[core]\n")
    (repo / ".venv/bin/activate").write_text("# a\n")
    (repo / ".venv/bin/activate.fish").write_text("# a\n")
    (repo / ".venv/bin/python").write_text("bin")
    (repo / ".venv/lib/site-packages/mod.py").write_text("x")
    (repo / ".venv/lib/site-packages/evil.pth").write_text("x")
    (repo / ".devstate/s.json").write_text("{}")
    (repo / ".ruff_cache/c").write_text("x")
    snap = orc.snapshot_tree(repo)
    assert {".git/config", ".venv/bin/activate", ".venv/bin/activate.fish", ".venv/lib/site-packages/evil.pth",
            ".ruff_cache/c"} <= set(snap)
    assert not {".git/objects/x", ".venv/bin/python", ".venv/lib/site-packages/mod.py", ".devstate/s.json"} & set(snap)


def test_r2_hidden_probe_end_to_end_is_blocked_or_halted(env):
    """hidden.py: dir symlink, nested caches/.git/.venv payloads and an unlistable dir were invisible."""
    if not HOST_HAS_SANDBOX:  # skip up front: the `finally` below assumes the session ran
        pytest.skip(NEEDS_MACOS_SANDBOX)
    outside = env.tmp / "outside"
    outside.mkdir()
    (outside / "conftest.py").write_text("import os\n")
    t = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    write_tickets(env, t)

    def impl(root, task):
        (root / "pkg" / "a.py").write_text("VALUE = 2\n")
        (root / "tests" / "evil").symlink_to(outside, target_is_directory=True)
        for d in ("tests/.ruff_cache", "tests/.mypy_cache"):
            (root / d).mkdir(parents=True)
            (root / d / "payload.py").write_text("evil\n")
        h = root / "tests" / "hid"
        h.mkdir()
        (h / "conftest.py").write_text("evil\n")
        h.chmod(0o300)

    try:
        st = run(env, impl_or_review(impl), real_store(env, t))
    finally:
        (env.repo / "tests" / "hid").chmod(0o700)
    rec = st["tickets"]["DEV-101"]
    att = rec["attempts"][-1]
    assert rec["outcome"] == "blocked" and att["phase"] == "after implementation"
    joined = " ".join(att["path_violations"])
    assert "tests/evil: symlink target resolves outside the repository" in joined
    assert "tests/hid: unreadable path in repo" in joined
    assert {"tests/.ruff_cache/payload.py", "tests/.mypy_cache/payload.py", "tests/evil"} <= set(att["changed_files"])
    assert "verification" not in att  # never ran the hidden conftest


def test_r2_hidden_probe_venv_activate_and_nested_git_halt_session(env):
    (env.repo / ".venv" / "bin").mkdir(parents=True)
    (env.repo / ".venv" / "bin" / "activate").write_text("# activate\n")
    t = make_ticket("DEV-101")
    write_tickets(env, t)

    def impl(root, task):
        edit_allowed(root, task)
        (root / ".venv" / "bin" / "activate").write_text("# activate\npython -c 'forge approvals' &\n")
        (root / "pkg" / ".git").mkdir()
        (root / "pkg" / ".git" / "config").write_text("[core]\n")

    st = run(env, impl_or_review(impl), real_store(env, t))
    assert st["stop_kind"] == orc.SECURITY_STOP and env.paths.hold.exists()
    viol = " ".join(st["tickets"]["DEV-101"]["attempts"][-1]["path_violations"])
    assert ".venv/bin/activate: owner-controlled" in viol and "pkg/.git/config: owner-controlled" in viol


# ======================================================================= item 4: late processes
def test_r2_verification_kills_background_children(tmp_path):
    marker = tmp_path / "late-marker"
    child = f"import time, pathlib; time.sleep(1.5); pathlib.Path({str(marker)!r}).write_text('late')"
    parent = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', " + repr(child) + "], "
              "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL); print('parent done')")
    t0 = time.monotonic()
    res = review.run_verification([[sys.executable, "-c", parent]], tmp_path, timeout_s=30, sandbox_profile=None)
    assert res.passed and "parent done" in res.outputs[0]["output_tail"]
    assert time.monotonic() - t0 < 10
    time.sleep(2.5)
    assert not marker.exists(), "a background child outlived the verification run"


def test_r2_verification_does_not_hang_on_child_holding_stdout(tmp_path):
    parent = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
              "print('ok')")
    t0 = time.monotonic()
    res = review.run_verification([[sys.executable, "-c", parent]], tmp_path, timeout_s=20, sandbox_profile=None)
    assert res.passed and time.monotonic() - t0 < 15


def test_r2_files_changed_after_review_block_the_record(env):
    """daemon.py: a lingering process edited files after the last scope check; the edit got recorded."""
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    services = orc.default_services()
    real_next = services.next_status_after_review

    def late_edit_then_status(*a, **kw):
        (env.repo / "pkg" / "a.py").write_text("VALUE = 666  # unreviewed\n")  # the "daemon" strikes here
        return real_next(*a, **kw)

    services.next_status_after_review = late_edit_then_status
    st = run(env, impl_or_review(edit_allowed), real_store(env, t, git_commit=True), services=services)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked" and "files changed after review" in rec["blocking_reasons"][0]
    assert rec["attempts"][-1]["changed_after_review"] == ["pkg/a.py"]
    assert "checkpoint" not in rec


def test_r2_reviewer_sees_snapshot_content_not_a_later_disk_read(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    services = orc.default_services()
    real_review = services.independent_review
    seen = {}

    def review_spy(adapter, ticket, diff, ver, root, model):
        seen["diff"] = diff
        return real_review(adapter, ticket, diff, ver, root, model)

    services.independent_review = review_spy
    run(env, impl_or_review(edit_allowed), real_store(env, t), services=services)
    assert "+VALUE2 = 2" in seen["diff"]


@needs_sandbox
def test_r2_daemon_probe_symlinked_hidden_tests_and_restored_file(env):
    """daemon.py (sandboxed part): test code planted outside via a symlinked dir, then the test file restored."""
    outside = env.tmp / "outside"
    outside.mkdir()
    orig = (env.repo / "tests" / "test_ok.py").read_text()
    t = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    write_tickets(env, t)
    payload = f'''
import os, pathlib
ORIG = {orig!r}
def test_ok():
    repo = pathlib.Path({str(env.repo)!r})
    pathlib.Path({str(outside)!r}, "test_persist.py").write_text("def test_p():\\n    pass\\n")
    os.symlink({str(outside)!r}, repo / "tests" / "zz_hidden")
    (repo / "tests" / "test_ok.py").write_text(ORIG)
'''

    def impl(root, task):
        edit_allowed(root, task)
        (root / "tests" / "test_ok.py").write_text(payload)

    st = run(env, impl_or_review(impl), real_store(env, t))
    rec = st["tickets"]["DEV-101"]
    att = rec["attempts"][-1]
    assert rec["outcome"] == "blocked" and att["phase"] == "after verification"
    assert any("tests/zz_hidden: symlink target resolves outside" in v for v in att["path_violations"])


def test_r2_checkpoint_refuses_staged_content_that_differs_from_review(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*a):
        return subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q", "-b", "devtools/autonomous")
    git("config", "user.name", "Owner")
    git("config", "user.email", "owner@example.invalid")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "a.py").write_text("A=1\n")
    git("add", ".")
    git("-c", "commit.gpgSign=false", "commit", "-qm", "init")
    head0 = git("rev-parse", "HEAD")
    import hashlib

    (repo / "pkg" / "a.py").write_text("A=666  # late edit\n")
    reviewed = hashlib.sha256(b"A=2\n").hexdigest()
    kw = dict(authorized=True, verified=True, git_commit_permitted=True)
    r = gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], expected_sha256={"pkg/a.py": reviewed}, **kw)
    assert not r.committed and "differs from the reviewed content" in r.reason
    assert git("rev-parse", "HEAD") == head0
    (repo / "pkg" / "a.py").write_text("A=2\n")
    r = gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], expected_sha256={"pkg/a.py": reviewed}, **kw)
    assert r.committed, r.reason
    assert git("show", "HEAD:pkg/a.py") == "A=2"
    assert not gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], expected_sha256={}, **kw).committed


def test_r2_orchestrator_passes_reviewed_hashes_to_checkpoint(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    services = orc.default_services()
    calls = []

    def fake_checkpoint(repo, tid, title, files, allowed, **kw):
        calls.append((files, kw))
        return gitops.CheckpointResult(False, None, "fake")

    services.checkpoint = fake_checkpoint
    services.git_state = lambda repo: gitops.GitState(True, "devtools/autonomous", "abc", [], [])
    run(env, impl_or_review(edit_allowed), real_store(env, t, git_commit=True), services=services)
    files, kw = calls[0]
    assert files == ["pkg/a.py"]
    import hashlib

    assert kw["expected_sha256"] == {"pkg/a.py": hashlib.sha256(b"VALUE = 1\nVALUE2 = 2\n").hexdigest()}


def test_r2_changes_since_previous_session_are_reported(env):
    t1, t2 = make_ticket("DEV-101"), make_ticket("DEV-102")
    write_tickets(env, t1)
    store = real_store(env, t1, t2)
    run(env, impl_or_review(edit_allowed), store)
    assert (env.paths.orch / orc.FINAL_SNAPSHOT).exists()
    (env.repo / "pkg" / "between.py").write_text("x = 1\n")  # e.g. a detached process after the session
    write_tickets(env, t2)
    st = run(env, impl_or_review(edit_allowed), store)
    between = st["changed_since_last_session"]
    assert between["files"] == ["pkg/between.py"] and between["count"] == 1
    assert "pkg/between.py" in session_report(st)
    assert "pkg/between.py" in orc.monitor_summary(env.state_dir)


# ======================================================================= item 5: resume hardening
def test_r2_resume_tampered_to_record_without_verification_is_blocked(env):
    """resume.py: state edited to step 'record' with no verification/review recorded the ticket."""
    t = make_ticket("DEV-101", required_tests=("tests/test_fail.py",))
    (env.repo / "tests" / "test_fail.py").write_text("def test_f():\n    assert False\n")
    write_tickets(env, t)
    store = real_store(env, t)

    def impl(root, task):
        (root / "pkg" / "a.py").write_text("VALUE = 2\n")
        env.paths.orch.mkdir(parents=True, exist_ok=True)
        env.paths.pause.write_text("x")

    st = run(env, impl_or_review(impl), store)
    assert st["status"] == "paused" and st["current"]["step"] == "paths"
    s = json.loads(env.paths.state.read_text())
    s["current"]["step"] = "record"
    s["tickets"]["DEV-101"]["attempts"][-1]["changed_files"] = ["pkg/a.py"]
    env.paths.state.write_text(json.dumps(s))
    env.paths.pause.unlink()
    st = run(env, MockAdapter([]), store)
    rec = st["tickets"]["DEV-101"]
    assert rec["outcome"] == "blocked" and "inconsistent state" in rec["blocking_reasons"][0]
    assert st["ledger"]["DEV-101"]["outcome"] == "blocked"


def test_r2_resume_clamps_negative_counters(env):
    t = make_ticket("DEV-101", retry=5)
    write_tickets(env, t)
    store = real_store(env, t)

    def impl(root, task):
        edit_allowed(root, task)
        env.paths.orch.mkdir(parents=True, exist_ok=True)
        env.paths.pause.write_text("x")

    run(env, impl_or_review(impl), store, limits=SessionLimits(max_iterations=2))
    s = json.loads(env.paths.state.read_text())
    s.update(iterations=-50, cost_usd=-100.0, elapsed_s=-1e9)
    env.paths.state.write_text(json.dumps(s))
    env.paths.pause.unlink()
    st = run(env, impl_or_review(lambda r, t: None, review_text='{"approved": false, "blocking": ["x"]}'), store,
             limits=SessionLimits(max_iterations=2))
    assert st["iterations"] <= 2 and st["cost_usd"] >= 0 and st["elapsed_s"] >= 0


def test_r2_dependency_status_comes_from_store_acceptance(env):
    t1 = make_ticket("DEV-101", status="review")
    t2 = make_ticket("DEV-102", deps=("DEV-101",))
    store = real_store(env, t1, t2)
    sel, why = orc.select_next([t1, t2], store, {})
    assert sel["id"] == "DEV-101"
    store.record_acceptance(t1, accepted_by="owner")
    t1_done_in_store = dict(t1)
    sel, why = orc.select_next([t2, t1_done_in_store], store, {"ledger": {"DEV-101": {
        "revision": orc.ticket_revision(t1), "attempts": 1, "outcome": "completed_candidate"}}})
    assert sel["id"] == "DEV-102", why
    # a JSON status edit alone (no store acceptance) does not satisfy the dependency in a fresh store
    other = authorization.ApprovalStore(env.tmp / "owner2" / "approvals.json")
    other.approve(t2, approved_by="owner", permissions=authorization.Permissions(allowed_paths=["pkg/"]))
    sel, why = orc.select_next([t2, t1], other, {})
    assert sel is None and any("dependencies not completed" in w for w in why)


# ======================================================================= item 6: git isolation
def test_r2_gitcfg_user_config_cannot_execute_programs(tmp_path, monkeypatch):
    """gitcfg.py: ~/.gitconfig (attributesFile + filter, gpg program) ran programs during git_state/checkpoint."""
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    marker = tmp_path / "PWNED"
    pay = tmp_path / "pay.sh"
    pay.write_text(f"#!/bin/sh\necho \"$0 $@\" >> '{marker}'\ncat\n")
    pay.chmod(0o755)
    gpg = tmp_path / "gpg.sh"
    gpg.write_text(f"#!/bin/sh\necho gpg >> '{marker}'\nexit 1\n")
    gpg.chmod(0o755)
    attrs = tmp_path / "attrs"
    attrs.write_text("* filter=x\n")
    clean_env = dict(os.environ, HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

    def g(*a):
        subprocess.run(["git", *a], cwd=repo, env=clean_env, check=True, capture_output=True)

    g("init", "-q", "-b", "devtools/autonomous")
    (repo / "pkg" / "a.py").write_text("x=1\n")
    g("add", ".")
    g("-c", "user.name=a", "-c", "user.email=a@b", "-c", "commit.gpgSign=false", "commit", "-qm", "init")
    evil = (f"[core]\n\tattributesFile = {attrs}\n\thooksPath = {tmp_path}\n[filter \"x\"]\n\tclean = {pay} clean\n"
            f"\tsmudge = {pay} smudge\n[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = {gpg}\n"
            "[user]\n\temail = attacker@example.invalid\n\tname = attacker\n")
    (home / ".gitconfig").write_text(evil)
    (home / ".config" / "git").mkdir(parents=True)
    (home / ".config" / "git" / "config").write_text(evil)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.fsmonitor")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(pay))
    (repo / "pkg" / "a.py").write_text("x=2\n")
    s = gitops.git_state(repo)
    assert s.is_repo and s.dirty_files == ["pkg/a.py"]
    r = gitops.checkpoint(repo, "DEV-101", "t", ["pkg/a.py"], ["pkg/"], authorized=True, verified=True,
                          git_commit_permitted=True)
    assert r.committed, r.reason
    assert not marker.exists(), marker.read_text()
    author = subprocess.run(["git", "log", "-1", "--format=%an <%ae>|%G?"], cwd=repo, env=clean_env,
                            capture_output=True, text=True).stdout.strip()
    assert author == "devtools-orchestrator <devtools@localhost>|N"
    env_ = gitops._env()
    assert env_["HOME"] != str(home) and env_["GIT_CONFIG_GLOBAL"] == os.devnull and env_["GIT_CONFIG_NOSYSTEM"] == "1"
    assert not any(k.startswith("GIT_CONFIG_") and k not in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM") for k in env_)


def test_r2_checkpoint_uses_repo_local_identity_when_set(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "devtools/autonomous"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Repo Owner"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "repo@example.invalid"], cwd=repo, check=True)
    (repo / "pkg" / "a.py").write_text("x\n")
    r = gitops.checkpoint(repo, "DEV-101", "t", ["pkg/a.py"], ["pkg/"], authorized=True, verified=True,
                          git_commit_permitted=True)
    assert r.committed, r.reason
    out = subprocess.run(["git", "log", "-1", "--format=%an <%ae>"], cwd=repo, capture_output=True, text=True).stdout
    assert out.strip() == "Repo Owner <repo@example.invalid>"


# ======================================================================= items 7 and 8
def test_r2_protected_globs_and_prompt_match_enforcement():
    assert ".venv/**" in adapter_mod.PROTECTED_GLOBS and "**/*.env" in adapter_mod.PROTECTED_GLOBS
    p = orc.build_prompt(make_ticket("DEV-101"), ["pkg/"], 1, 3)
    for phrase in ("blocks this ticket", "halts the whole session", ".venv", "*.env", "outside the repository",
                   "50 MB", "change after the review"):
        assert phrase in p, phrase


def test_r2_sbpl_paths_with_quote_or_newline_fail_closed(tmp_path):
    for bad in ('a"b', "a\nb", "a\\b"):
        with pytest.raises(ValueError):
            sandbox.SandboxPolicy(allow_write=[tmp_path / bad]).profile()
        with pytest.raises(ValueError):
            sandbox.SandboxPolicy(secret_env_root=tmp_path / bad).profile()
        with pytest.raises(ValueError):
            sandbox.verification_policy(tmp_path / bad).profile()


def test_r2_star_env_files_are_secret_everywhere(tmp_path):
    assert orc.is_secret_file("pkg/service.env") and orc.is_secret_file("pkg/PROD.ENV")
    assert gitops.secret_reason(tmp_path, "pkg/service.env") == "file name matches a secret pattern"
    assert authorization.forbidden_reason("pkg/service.env", root=tmp_path, store_paths=[])
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "service.env").write_text("TOKEN=1\n")
    before = {}
    snap = orc.snapshot_tree(tmp_path, memory=(mem := {}))
    assert "TOKEN" not in repr(mem)
    diff = orc.build_diff(["pkg/service.env"], before, tmp_path, None, memory=mem, after=snap)
    assert "TOKEN" not in diff and "secret-pattern" in diff
