import os
import stat
import subprocess

import pytest

from security_agent.config import Limits
from security_agent.snapshot import IntakeError, is_repo_approved, parse_github_url, snapshot_local


def make_repo(tmp_path):
    src = tmp_path / "repo"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_text("print('a')\n")
    (src / ".env").write_text("OPENAI_API_KEY=sk-should-not-be-copied\n")
    (src / "big.py").write_text("x = 1\n" * 50000)
    (src / "node_modules").mkdir()
    (src / "node_modules" / "x.py").write_text("x")
    os.symlink(src / "pkg" / "a.py", src / "pkg" / "link.py")
    return src


def test_snapshot_excludes_secrets_symlinks_and_large_files(tmp_path, store):
    src = make_repo(tmp_path)
    snap = snapshot_local(src, store, Limits(max_file_bytes=10_000))
    assert snap.python_files == ["pkg/a.py"]
    reasons = {s["path"]: s["reason"] for s in snap.skipped}
    assert "credential" in reasons[".env"]
    assert "symlink" in reasons["pkg/link.py"]
    assert "too large" in reasons["big.py"]
    assert not (snap.path / ".env").exists()


def test_snapshot_is_read_only_and_source_untouched(tmp_path, store):
    src = make_repo(tmp_path)
    before = (src / "pkg" / "a.py").read_text()
    snap = snapshot_local(src, store)
    mode = (snap.path / "pkg" / "a.py").stat().st_mode
    assert not mode & stat.S_IWUSR
    assert (src / "pkg" / "a.py").read_text() == before


def test_snapshot_id_is_content_addressed(tmp_path, store):
    src = make_repo(tmp_path)
    s1 = snapshot_local(src, store)
    s2 = snapshot_local(src, store)
    assert s1.snapshot_id == s2.snapshot_id
    (src / "pkg" / "a.py").write_text("print('changed')\n")
    s3 = snapshot_local(src, store)
    assert s3.snapshot_id != s1.snapshot_id


def test_snapshot_records_git_commit_and_dirty_state(tmp_path, store):
    src = tmp_path / "g"
    src.mkdir()
    (src / "m.py").write_text("x = 1\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", *cmd], cwd=src, check=True, env=env)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True).stdout.strip()
    snap = snapshot_local(src, store)
    assert snap.commit == head and snap.dirty is False
    (src / "m.py").write_text("x = 2\n")
    assert snapshot_local(src, store).dirty is True


def test_github_url_validation_and_approval():
    assert parse_github_url("https://github.com/owner/repo") == ("owner", "repo")
    assert parse_github_url("https://github.com/owner/repo.git") == ("owner", "repo")
    for bad in ("http://github.com/o/r", "https://evil.com/o/r", "https://github.com/o/r/../x", "git@github.com:o/r"):
        with pytest.raises(IntakeError):
            parse_github_url(bad)
    assert not is_repo_approved("o", "r", "")
    assert is_repo_approved("o", "r", "o/r")
    assert is_repo_approved("o", "r", "x/y, o/*")
    assert not is_repo_approved("o", "r2", "o/r")


def test_github_intake_refuses_unapproved_repo(tmp_path):
    from security_agent.snapshot import snapshot_github

    with pytest.raises(IntakeError, match="APPROVED_GITHUB_REPOS"):
        snapshot_github("https://github.com/some/repo", tmp_path, approved="")
    with pytest.raises(IntakeError, match="invalid ref"):
        snapshot_github("https://github.com/some/repo", tmp_path, ref="--upload-pack=x", approved="some/repo")
