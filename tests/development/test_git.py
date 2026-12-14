"""DEV-008: local Git checkpoints, exercised against real `git` in tmp_path repositories."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from devtools import gitops
from devtools.gitops import checkpoint, git_state, sanitize_summary

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

ALLOWED = ["devtools/", "tests/development/"]
OK = dict(authorized=True, verified=True, git_commit_permitted=True)


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch, tmp_path):
    # never pick up the developer's global/system git config (hooks, signing, templates)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("DEVTOOLS_APPROVAL_STORE", str(tmp_path / "cfg" / "approvals.json"))


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.name", "Test Owner")
    git(r, "config", "user.email", "owner@example.invalid")
    git(r, "config", "commit.gpgsign", "false")
    (r / "README.md").write_text("readme\n")
    (r / "devtools").mkdir()
    (r / "devtools" / "existing.py").write_text("x = 1\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "initial")
    return r


def write(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def test_git_state_reports_without_modifying(repo):
    write(repo, "devtools/new.py", "y = 2\n")
    write(repo, "devtools/existing.py", "x = 3\n")
    st = git_state(repo)
    assert st.is_repo and st.branch == "main" and re.fullmatch(r"[0-9a-f]{40}", st.head)
    assert st.dirty_files == ["devtools/existing.py"] and st.untracked == ["devtools/new.py"]
    assert git(repo, "diff", "--cached", "--name-only") == ""


def test_not_a_repo_refused(tmp_path):
    plain = tmp_path / "plain"
    (plain / "devtools").mkdir(parents=True)
    (plain / "devtools" / "a.py").write_text("a\n")
    assert git_state(plain).is_repo is False
    res = checkpoint(plain, "DEV-008", "summary", ["devtools/a.py"], ALLOWED, **OK)
    assert not res.committed and "not the root of a Git work tree" in res.reason


def test_subdirectory_of_repo_is_not_treated_as_repo(repo):
    assert git_state(repo / "devtools").is_repo is False


@pytest.mark.parametrize("flags,why", [
    (dict(authorized=False, verified=True, git_commit_permitted=True), "not owner-authorized"),
    (dict(authorized=True, verified=False, git_commit_permitted=True), "verification"),
    (dict(authorized=True, verified=True, git_commit_permitted=False), "permit Git commits"),
    (dict(authorized=True, verified=True), "permit Git commits"),  # default is not permitted
])
def test_refuses_without_authorization_verification_permission(repo, flags, why):
    write(repo, "devtools/new.py", "y = 2\n")
    head = git(repo, "rev-parse", "HEAD")
    res = checkpoint(repo, "DEV-008", "add new", ["devtools/new.py"], ALLOWED, **flags)
    assert not res.committed and res.commit_hash is None and why in res.reason
    assert git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "branch", "--show-current") == "main"
    assert git(repo, "diff", "--cached", "--name-only") == ""


def test_commits_only_listed_files_with_ticket_message(repo):
    git(repo, "switch", "-q", "-c", "devtools/autonomous")
    write(repo, "devtools/new.py", "y = 2\n")
    write(repo, "devtools/existing.py", "x = 3\n")
    write(repo, "tests/development/test_new.py", "def test(): pass\n")
    # unrelated dirty work: modified tracked file, untracked file, and a file someone else staged
    write(repo, "README.md", "owner edit in progress\n")
    write(repo, "devtools/scratch.py", "wip\n")
    write(repo, "devtools/staged_by_owner.py", "staged\n")
    git(repo, "add", "devtools/staged_by_owner.py")

    res = checkpoint(repo, "DEV-008", "Add checkpoint\nsecond line", ["devtools/new.py", "./devtools/existing.py",
                                                                      "tests/development/test_new.py"], ALLOWED, **OK)
    assert res.committed, res.reason
    assert res.commit_hash == git(repo, "rev-parse", "HEAD")
    assert res.staged == ["devtools/new.py", "devtools/existing.py", "tests/development/test_new.py"]
    assert git(repo, "log", "-1", "--format=%B") == "[DEV-008] Add checkpoint second line"
    committed = git(repo, "show", "--name-only", "--format=", "HEAD").splitlines()
    assert sorted(committed) == ["devtools/existing.py", "devtools/new.py", "tests/development/test_new.py"]
    # unrelated work preserved exactly and not committed
    assert (repo / "README.md").read_text() == "owner edit in progress\n"
    assert (repo / "devtools" / "scratch.py").read_text() == "wip\n"
    st = git_state(repo)
    assert "README.md" in st.dirty_files and "devtools/scratch.py" in st.untracked
    assert git(repo, "diff", "--cached", "--name-only") == "devtools/staged_by_owner.py"


def test_creates_branch_when_worktree_only_has_listed_changes(repo):
    write(repo, "devtools/new.py", "y = 2\n")
    res = checkpoint(repo, "DEV-008", "first checkpoint", ["devtools/new.py"], ALLOWED, **OK)
    assert res.committed, res.reason
    assert git(repo, "branch", "--show-current") == "devtools/autonomous"
    assert git(repo, "log", "-1", "--format=%s", "main") == "initial"
    # second checkpoint from main switches to the existing branch
    git(repo, "switch", "-q", "main")
    write(repo, "devtools/other.py", "z\n")
    res2 = checkpoint(repo, "DEV-008", "second", ["devtools/other.py"], ALLOWED, **OK)
    assert res2.committed, res2.reason
    assert git(repo, "log", "-1", "--format=%s", "devtools/autonomous") == "[DEV-008] second"


def test_dirty_worktree_on_other_branch_preserved_and_refused(repo):
    write(repo, "devtools/new.py", "y = 2\n")
    write(repo, "README.md", "owner edit\n")
    head = git(repo, "rev-parse", "HEAD")
    res = checkpoint(repo, "DEV-008", "x", ["devtools/new.py"], ALLOWED, **OK)
    assert not res.committed and "not switching branches" in res.reason
    assert git(repo, "branch", "--show-current") == "main"
    assert git(repo, "rev-parse", "HEAD") == head
    assert (repo / "README.md").read_text() == "owner edit\n"
    assert (repo / "devtools" / "new.py").exists()
    assert git(repo, "branch", "--list", "devtools/autonomous") == ""
    assert git(repo, "stash", "list") == ""


@pytest.mark.parametrize("rel,content", [
    ("devtools/.env", "TOKEN=abc\n"),
    ("devtools/server.pem", "cert\n"),
    ("devtools/id_ed25519", "key\n"),
    ("devtools/config.py", "KEY = 'AKIA" + "ABCDEFGHIJKLMNOP'\n"),
    ("devtools/k.py", "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n"),
], ids=["dotenv", "pem", "ssh-key-name", "aws-key-content", "private-key-content"])
def test_secret_file_refused(repo, rel, content):
    git(repo, "switch", "-q", "-c", "devtools/autonomous")
    write(repo, rel, content)
    head = git(repo, "rev-parse", "HEAD")
    res = checkpoint(repo, "DEV-008", "x", [rel], ALLOWED, **OK)
    assert not res.committed and ("secret" in res.reason), res.reason
    assert git(repo, "rev-parse", "HEAD") == head
    assert git(repo, "diff", "--cached", "--name-only") == ""


@pytest.mark.parametrize("files", [
    ["README.md"],                       # outside allowed_paths
    ["project/tickets/DEV-008.json"],     # agents never edit tickets
    ["../outside.py"],
    ["/etc/hosts"],
    [".git/config"],
])
def test_path_policy_violations_refused(repo, files):
    git(repo, "switch", "-q", "-c", "devtools/autonomous")
    write(repo, "README.md", "changed\n")
    write(repo, "project/tickets/DEV-008.json", "{}\n")
    res = checkpoint(repo, "DEV-008", "x", files, ALLOWED, **OK)
    assert not res.committed and "path policy violation" in res.reason


def test_unchanged_or_missing_files_and_bad_inputs_refused(repo):
    git(repo, "switch", "-q", "-c", "devtools/autonomous")
    assert "no changes" in checkpoint(repo, "DEV-008", "x", ["devtools/existing.py"], ALLOWED, **OK).reason
    assert "no changes" in checkpoint(repo, "DEV-008", "x", ["devtools/missing.py"], ALLOWED, **OK).reason
    write(repo, "devtools/new.py", "y\n")
    assert "invalid ticket id" in checkpoint(repo, "dev-8; rm", "x", ["devtools/new.py"], ALLOWED, **OK).reason
    assert "empty commit summary" in checkpoint(repo, "DEV-008", " \n\t", ["devtools/new.py"], ALLOWED, **OK).reason
    assert "no files" in checkpoint(repo, "DEV-008", "x", [], ALLOWED, **OK).reason
    assert "invalid branch" in checkpoint(repo, "DEV-008", "x", ["devtools/new.py"], ALLOWED, branch="-f",
                                          **OK).reason


def test_repository_hooks_are_not_executed(repo):
    git(repo, "switch", "-q", "-c", "devtools/autonomous")
    marker = repo.parent / "hook-ran"
    hook = repo / ".git" / "hooks" / "post-commit"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
    hook.chmod(0o755)
    write(repo, "devtools/new.py", "y\n")
    res = checkpoint(repo, "DEV-008", "x", ["devtools/new.py"], ALLOWED, **OK)
    assert res.committed, res.reason
    assert not marker.exists()


def test_sanitize_summary():
    assert sanitize_summary("a\nb\r\n\x1b[31mc ") == "a b [31mc"
    assert len(sanitize_summary("x" * 200)) == 72


def test_no_remote_code_in_gitops():
    src = Path(gitops.__file__).read_text()
    for sub in ("push", "merge", "remote", "fetch", "pull", "clone", "ls-remote", "reset", "stash", "clean",
                "rebase", "restore"):
        assert not re.search(rf"""["']{sub}["']""", src), f"git subcommand {sub!r} found in gitops.py"
    assert "shell=True" not in src
    assert "--force" not in src and '"-f"' not in src and '"-A"' not in src and '"--all"' not in src


def test_initial_commit_in_unborn_repo(tmp_path):
    r = tmp_path / "fresh"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.name", "Test Owner")
    git(r, "config", "user.email", "owner@example.invalid")
    write(r, "devtools/a.py", "a\n")
    assert git_state(r).head is None
    res = checkpoint(r, "DEV-008", "initial checkpoint", ["devtools/a.py"], ALLOWED, **OK)
    assert res.committed, res.reason
    assert git(r, "branch", "--show-current") == "devtools/autonomous"
