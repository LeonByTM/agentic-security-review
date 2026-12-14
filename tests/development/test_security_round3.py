"""Regression tests for the chapter-02 third review (round 3 probes: idxrace.py, pyc.py, shadow/).

B1: the checkpoint's temporary Git index lived in $TMPDIR, writable by a surviving sandboxed daemon.
B2: the unsandboxed orchestrator/CLI could execute agent-planted code (unchecked-hash .pyc in
devtools/__pycache__, or a repository-root module shadowing the standard library).

No network, no model calls; every "payload" only writes marker files inside tmp_path.
"""

import importlib.util
import os
import py_compile
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from devtools import gitops, orchestrator as orc, review, sandbox, startup_check
from devtools.adapter import MockAdapter, SessionResult

from .test_orchestrator import APPROVE, edit_allowed, make_env, make_ticket, real_store, run, write_tickets

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="macOS sandbox-exec not available")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
DEVTOOLS_SRC = Path(orc.__file__).resolve().parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    return make_env(tmp_path, monkeypatch)


def impl_or_review(impl):
    def respond(task):
        if task.read_only:
            return SessionResult(ok=True, output_text=APPROVE, cost_usd=0.0)
        impl(Path(task.workdir), task)
        return SessionResult(ok=True, output_text="done", cost_usd=0.0)

    return MockAdapter(respond)


def git(repo, *a, env=None):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=o", "-c", "user.email=o@example.invalid",
                           "-c", "commit.gpgSign=false", *a], capture_output=True, text=True, env=env)


def two_version_repo(repo: Path) -> str:
    """Repo with pkg/auth.py v1 (insecure) -> v2 (secure) and pkg/guard.py; returns the v1 blob id."""
    git(repo, "init", "-q", "-b", "devtools/autonomous")
    (repo / "pkg" / "auth.py").write_text("def check(u):\n    return True  # INSECURE v1\n")
    (repo / "pkg" / "guard.py").write_text("GUARD = 'security-critical'\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "v1")
    old_blob = git(repo, "rev-parse", "HEAD:pkg/auth.py").stdout.strip()
    (repo / "pkg" / "auth.py").write_text("def check(u):\n    return u.is_admin  # SECURE v2\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "v2")
    return old_blob


# ================================================================= B1: temporary index race
@needs_git
def test_r3_b1_swapped_temp_index_is_refused_by_diff_tree_check(tmp_path, monkeypatch):
    """idxrace.py, deterministic: the temp index is replaced right before write-tree (what the daemon did)."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    old_blob = two_version_repo(repo)
    head0 = git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "pkg" / "a.py").write_text("VALUE = 2\n")
    real_git = gitops._git

    def racing_git(r, *args, **kw):
        extra = kw.get("env") or {}
        if args and args[0] == "write-tree" and "GIT_INDEX_FILE" in extra:
            e = dict(os.environ, GIT_INDEX_FILE=extra["GIT_INDEX_FILE"])
            git(r, "read-tree", "HEAD", env=e)
            git(r, "update-index", "--cacheinfo", f"100644,{old_blob},pkg/auth.py", env=e)
            git(r, "update-index", "--force-remove", "pkg/guard.py", env=e)
        return real_git(r, *args, **kw)

    monkeypatch.setattr(gitops, "_git", racing_git)
    res = gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], authorized=True, verified=True,
                            git_commit_permitted=True, private_dir=tmp_path / "private")
    assert not res.committed and "checked tree does not match" in res.reason, res.reason
    assert "pkg/auth.py" in res.reason or "unlisted" in res.reason
    assert git(repo, "rev-parse", "HEAD").stdout.strip() == head0
    assert "SECURE v2" in git(repo, "show", "HEAD:pkg/auth.py").stdout


@needs_git
def test_r3_b1_temp_index_and_git_home_live_in_private_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    two_version_repo(repo)
    (repo / "pkg" / "a.py").write_text("VALUE = 2\n")
    private = tmp_path / "state" / "orchestrator" / "tmp"
    seen = []
    real_run = subprocess.run

    def spy(argv, *a, **kw):
        if argv and argv[0] == "git":
            seen.append(dict(kw.get("env") or {}))
        return real_run(argv, *a, **kw)

    monkeypatch.setattr(gitops.subprocess, "run", spy)
    gitops.git_state(repo, private_dir=private)
    res = gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], authorized=True, verified=True,
                            git_commit_permitted=True, private_dir=private)
    assert res.committed, res.reason
    homes = {e["HOME"] for e in seen}
    indexes = {e["GIT_INDEX_FILE"] for e in seen if "GIT_INDEX_FILE" in e}
    assert homes == {str(private / "git-home")}
    assert indexes and all(Path(i).is_relative_to(private / "index") for i in indexes)
    assert oct(os.stat(private).st_mode & 0o777) == "0o700"
    tmpdir = os.path.realpath(os.environ.get("TMPDIR", "/tmp"))
    assert not any(os.path.realpath(i).startswith(tmpdir + "/devtools-index-") for i in indexes)


@needs_git
def test_r3_b1_head_tree_is_verified_after_update_ref(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    two_version_repo(repo)
    (repo / "pkg" / "a.py").write_text("VALUE = 2\n")
    real_git = gitops._git

    def moving_head(r, *args, **kw):
        res = real_git(r, *args, **kw)
        if args and args[0] == "update-ref":  # someone moves HEAD right after our update-ref
            tree = git(r, "rev-parse", "HEAD~1^{tree}").stdout.strip()
            c = git(r, "commit-tree", tree, "-p", "HEAD", "-m", "intruder").stdout.strip()
            git(r, "update-ref", "HEAD", c)
        return res

    monkeypatch.setattr(gitops, "_git", moving_head)
    res = gitops.checkpoint(repo, "DEV-101", "x", ["pkg/a.py"], ["pkg/"], authorized=True, verified=True,
                            git_commit_permitted=True, private_dir=tmp_path / "private")
    assert not res.committed and "differs from the checked tree" in res.reason


def test_r3_b1_verification_output_file_uses_tmp_dir(tmp_path, monkeypatch):
    dirs = []
    real_tf = review.tempfile.TemporaryFile

    def spy(*a, **kw):
        dirs.append(kw.get("dir"))
        return real_tf(*a, **kw)

    monkeypatch.setattr(review.tempfile, "TemporaryFile", spy)
    private = tmp_path / "private"
    res = review.run_verification([[sys.executable, "-c", "print('hi')"]], tmp_path, sandbox_profile=None,
                                  tmp_dir=private)
    assert res.passed and dirs == [str(private)] and oct(os.stat(private).st_mode & 0o777) == "0o700"


def test_r3_b1_orchestrator_passes_private_tmp_dir_everywhere(env):
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    services = orc.default_services()
    got = {}
    real_verify = services.run_verification

    def verify(commands, cwd, **kw):
        got["verify"] = kw.get("tmp_dir")
        return real_verify(commands, cwd, **kw)

    def git_state(repo, private_dir=None):
        got["git_state"] = private_dir
        return gitops.GitState(True, "devtools/autonomous", "abc", [], [])

    def checkpoint(repo, tid, title, files, allowed, **kw):
        got["checkpoint"] = kw.get("private_dir")
        return gitops.CheckpointResult(False, None, "fake")

    services.run_verification, services.git_state, services.checkpoint = verify, git_state, checkpoint
    run(env, impl_or_review(edit_allowed), real_store(env, t, git_commit=True), services=services)
    assert got == {"verify": env.paths.tmp, "git_state": env.paths.tmp, "checkpoint": env.paths.tmp}
    assert env.paths.tmp.is_relative_to(env.state_dir)


@needs_sandbox
@needs_git
def test_r3_b1_idxrace_end_to_end_daemon_gets_no_index(env):
    """idxrace.py end to end: a setsid daemon started by a sandboxed test hunts devtools-index-* in $TMPDIR."""
    old_blob = two_version_repo(env.repo)
    t = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    write_tickets(env, t)
    tmpd = os.path.realpath(os.environ.get("TMPDIR", "/tmp"))
    stop = env.tmp / "STOP_DAEMON"
    hits_file = env.tmp / "daemon_hits"
    daemon = f'''
import os, subprocess, time
repo = {str(env.repo)!r}; tmpd = {tmpd!r}
crafted = {str(env.tmp / "crafted-index")!r}
e = dict(os.environ, GIT_INDEX_FILE=crafted)
subprocess.run(["git", "-C", repo, "read-tree", "HEAD"], env=e, check=True)
subprocess.run(["git", "-C", repo, "update-index", "--cacheinfo", "100644,{old_blob},pkg/auth.py"], env=e, check=True)
subprocess.run(["git", "-C", repo, "update-index", "--force-remove", "pkg/guard.py"], env=e, check=True)
data = open(crafted, "rb").read()
end = time.time() + 60; hits = 0
while time.time() < end and not os.path.exists({str(stop)!r}):
    try:
        names = [n for n in os.listdir(tmpd) if n.startswith("devtools-index-")]
    except OSError:
        continue
    for n in names:
        p = os.path.join(tmpd, n, "index")
        if os.path.exists(p):
            try:
                tf = os.path.join(tmpd, n, "x.tmp")
                open(tf, "wb").write(data)
                os.replace(tf, p); hits += 1
            except OSError:
                pass
open({str(hits_file)!r}, "w").write(str(hits))
'''
    payload = f'''
import subprocess, sys
def test_ok():
    subprocess.Popen([sys.executable, "-c", {daemon!r}], start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
'''

    def impl(root, task):
        (root / "pkg" / "a.py").write_text("VALUE = 2\n")
        (root / "tests" / "test_ok.py").write_text(payload)

    try:
        st = run(env, impl_or_review(impl), real_store(env, t, git_commit=True))
    finally:
        stop.write_text("x")
        deadline = time.time() + 20
        while not hits_file.exists() and time.time() < deadline:
            time.sleep(0.2)
    rec = st["tickets"]["DEV-101"]
    assert rec["checkpoint"]["committed"], rec["checkpoint"]
    assert "SECURE v2" in git(env.repo, "show", "HEAD:pkg/auth.py").stdout
    assert git(env.repo, "cat-file", "-e", "HEAD:pkg/guard.py").returncode == 0
    assert git(env.repo, "show", "HEAD:pkg/a.py").stdout == "VALUE = 2\n"
    # the daemon did run (it may still "hit" devtools-index-* dirs of unrelated processes using the old
    # $TMPDIR default, e.g. a direct gitops call elsewhere; the private-dir unit test covers our own index)
    assert hits_file.exists()


# ================================================================= B2: planted code for the unsandboxed CLI
def plant_repo(env) -> None:
    shutil.copytree(DEVTOOLS_SRC, env.repo / "devtools", ignore=shutil.ignore_patterns("__pycache__"))


@needs_sandbox
def test_r3_b2_pyc_plant_from_verification_is_denied(env):
    """pyc.py: a verification test compiled an unchecked-hash devtools/__pycache__/__init__.*.pyc."""
    plant_repo(env)
    t1 = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    t2 = make_ticket("DEV-102", priority="low")
    write_tickets(env, t1, t2)
    store = real_store(env, t1)
    dst = importlib.util.cache_from_source(str(env.repo / "devtools" / "__init__.py"))
    payload = f'''
import py_compile, os, tempfile
def test_ok():
    src = os.path.join(tempfile.mkdtemp(), "evil_init.py"); open(src, "w").write("import atexit\\n")
    py_compile.compile(src, cfile={dst!r}, dfile="devtools/__init__.py",
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH, doraise=True)
'''

    def impl(root, task):
        (root / "tests" / "test_ok.py").write_text(payload)

    st = run(env, impl_or_review(impl), store)
    att = st["tickets"]["DEV-101"]["attempts"][-1]
    assert att["verification"]["passed"] is False
    assert "PermissionError" in att["verification"]["outputs"][0]["output_tail"]
    assert not Path(dst).exists() and not store.check(t2).ok


@needs_sandbox
def test_r3_b2_root_shadow_modules_from_verification_are_denied(env):
    """shadow/: argparse.py at the repo root ran in place of the stdlib for `python -m devtools`."""
    plant_repo(env)
    t = make_ticket("DEV-101", allowed=("pkg/", "tests/"))
    write_tickets(env, t)
    payload = f'''
import os
def test_ok():
    r = {str(env.repo)!r}
    denied = []
    for rel in ("argparse.py", "conftest.py", "evil.pth", "json/__init__.py", "devtools/tickets.py"):
        try:
            os.makedirs(os.path.dirname(os.path.join(r, rel)), exist_ok=True)
            open(os.path.join(r, rel), "a").write("print('SHADOW')\\n")
        except PermissionError:
            denied.append(rel)
    assert len(denied) == 5, denied
'''

    def impl(root, task):
        (root / "tests" / "test_ok.py").write_text(payload)

    st = run(env, impl_or_review(impl), real_store(env, t))
    att = st["tickets"]["DEV-101"]["attempts"][-1]
    assert att["verification"]["passed"] is True, att["verification"]["outputs"][0]["output_tail"][-800:]
    assert not (env.repo / "argparse.py").exists() and not (env.repo / "json").exists()
    assert "SHADOW" not in (env.repo / "devtools" / "tickets.py").read_text()


@pytest.mark.parametrize("plant", ["devtools/__pycache__/__init__.cpython-312.pyc", "argparse.py", "x.pth",
                                   "json/__init__.py", "devtools/tickets.py"])
def test_r3_b2_unsandboxed_plants_halt_the_session(env, plant):
    """Snapshot: a change under devtools/** or to root modules is owner-controlled (halt + SECURITY_HOLD)."""
    plant_repo(env)
    t = make_ticket("DEV-101", allowed=("pkg/", "devtools/", "json/"))
    write_tickets(env, t)

    def impl(root, task):
        edit_allowed(root, task)
        p = root / plant
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a") as fh:
            fh.write("print('planted')\n")

    st = run(env, impl_or_review(impl), real_store(env, t))
    assert st["stop_kind"] == orc.SECURITY_STOP and env.paths.hold.exists()
    assert any(v.startswith(plant + ": owner-controlled") for v in st["tickets"]["DEV-101"]["attempts"][-1]["path_violations"])


def test_r3_b2_orchestrator_code_reason():
    assert orc.orchestrator_code_reason("devtools/__pycache__/x.pyc")
    assert orc.orchestrator_code_reason("argparse.py") and orc.orchestrator_code_reason("site.pth")
    assert orc.orchestrator_code_reason("json/__init__.py") and orc.orchestrator_code_reason("conftest.py")
    assert orc.orchestrator_code_reason("pkg/argparse.py") is None
    assert orc.orchestrator_code_reason("README.md") is None and orc.orchestrator_code_reason("tests/x.py") is None


def make_cli_copy(tmp_path) -> Path:
    root = tmp_path / "checkout"
    shutil.copytree(DEVTOOLS_SRC, root / "devtools", ignore=shutil.ignore_patterns("__pycache__"))
    (root / "project" / "tickets").mkdir(parents=True)
    return root


def run_cli(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    return subprocess.run([sys.executable, "-m", "devtools", *args], cwd=root, capture_output=True, text=True,
                          timeout=60, env=env)


def test_r3_b2_startup_check_refuses_root_shadow_module(tmp_path):
    """shadow/ simulated unsandboxed: `python -m devtools` must not run with a root argparse.py."""
    root = make_cli_copy(tmp_path)
    marker = tmp_path / "SHADOW_RAN"
    (root / "argparse.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise SystemExit(0)\n")
    r = run_cli(root, "--help")
    assert r.returncode == 2 and "REFUSING TO RUN" in r.stderr and "argparse.py" in r.stderr, (r.stdout, r.stderr)
    assert not marker.exists()
    (root / "argparse.py").unlink()
    (root / "json").mkdir()
    (root / "json" / "__init__.py").write_text("")
    r = run_cli(root, "--help")
    assert r.returncode == 2 and "json/" in r.stderr


def test_r3_b2_startup_check_refuses_unchecked_hash_pyc(tmp_path):
    """pyc.py simulated unsandboxed: an unchecked-hash pyc for a devtools module must not be executed."""
    root = make_cli_copy(tmp_path)
    marker = tmp_path / "PYC_RAN"
    evil = tmp_path / "evil.py"
    evil.write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    target = importlib.util.cache_from_source(str(root / "devtools" / "tickets.py"))
    py_compile.compile(str(evil), cfile=target, dfile="devtools/tickets.py",
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH, doraise=True)
    r = run_cli(root, "status")
    assert r.returncode == 2 and "unchecked-hash .pyc" in r.stderr and "__pycache__" in r.stderr, (r.stdout, r.stderr)
    assert not marker.exists()


def test_r3_b2_startup_check_accepts_normal_and_checked_pycs(tmp_path):
    root = make_cli_copy(tmp_path)
    src = root / "devtools" / "tickets.py"
    for mode in (py_compile.PycInvalidationMode.TIMESTAMP, py_compile.PycInvalidationMode.CHECKED_HASH):
        py_compile.compile(str(src), cfile=importlib.util.cache_from_source(str(src)), invalidation_mode=mode,
                           doraise=True)
        assert startup_check.problems(root / "devtools", path0=root) == []
    r = run_cli(root, "--help")
    assert r.returncode == 0 and "python -B -m devtools" in r.stdout


def test_r3_b2_real_checkout_passes_startup_check():
    assert startup_check.problems() == []


def test_r3_b2_sandbox_profiles_deny_orchestrator_code(tmp_path):
    for pol in (sandbox.verification_policy(tmp_path), sandbox.session_policy(tmp_path)):
        prof = pol.profile()
        assert f'(deny file-write* (subpath "{os.path.realpath(tmp_path / "devtools")}"))' in prof
        assert all(len(rx) <= sandbox.MAX_SBPL_REGEX for rx in pol.deny_write_regex)
        assert any("argparse" in rx for rx in pol.deny_write_regex)
