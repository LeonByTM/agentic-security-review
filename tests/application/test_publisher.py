"""Publisher (posting PR review comments): offline, with a fake GitHub. Nothing leaves the machine."""

import io
import json
import tarfile

import pytest

from security_agent import publisher
from security_agent.github.pr import fetch_pr_context

from .test_github_integration import HEAD, OTHER, FakeGitHub, finding, no_network, result  # noqa: F401


def _tarball(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data
                tar.addfile(info)
            else:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
    return buf.getvalue()


def test_tarball_is_extracted_as_data_only(tmp_path):
    blob = _tarball([("o-r-abc/", "dir", b""), ("o-r-abc/app/views.py", "file", b"x = 1\n"),
                     ("o-r-abc/link.py", "symlink", "/etc/passwd"), ("o-r-abc/../../evil.py", "file", b"y"),
                     ("o-r-abc/big.bin", "file", b"0" * (publisher.MAX_MEMBER_BYTES + 1))])
    written = publisher.extract_tarball(blob, tmp_path)
    assert written == ["app/views.py"]
    assert (tmp_path / "app" / "views.py").read_text() == "x = 1\n"
    assert not (tmp_path / "link.py").exists() and not (tmp_path.parent / "evil.py").exists()


class Harness:
    """Fake GitHub reads + captured writes; the pipeline is replaced by a fixed result."""

    def __init__(self, monkeypatch, findings, head=HEAD, existing=()):
        self.posts, self.head = [], head
        gh = FakeGitHub()
        monkeypatch.setattr(publisher, "fetch_pr_context",
                            lambda o, r, n: fetch_pr_context(o, r, n, getter=gh) if self.head == HEAD else
                            _with_head(fetch_pr_context(o, r, n, getter=gh), self.head))
        monkeypatch.setattr(publisher, "_get", lambda url: list(existing) if "comments" in url else [])
        monkeypatch.setenv("GITHUB_TOKEN", "test-token")

        def fake_request(url, *, data=None, **kw):
            if data is None:
                return _tarball([("o-r-x/app/views.py", "file", b"print(1)\n")])
            self.posts.append((url, json.loads(data)))
            return json.dumps({"id": 1, "html_url": "https://github.com/owner/repo/pull/7#r1"}).encode()

        monkeypatch.setattr(publisher, "_request", fake_request)
        import security_agent.pipeline as pipeline
        monkeypatch.setattr(pipeline, "run_mode", lambda snap, mode, settings, *a, **k: result(findings))


def _with_head(ctx, head):
    ctx.head_sha = head
    return ctx


def test_preview_only_never_posts(monkeypatch, capsys):
    h = Harness(monkeypatch, [finding("app/views.py", 12)])
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", HEAD]) == 0
    assert h.posts == [] and "preview only" in capsys.readouterr().out


def test_publish_posts_exactly_one_validated_comment_review(monkeypatch):
    h = Harness(monkeypatch, [finding("app/views.py", 12)])
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", HEAD, "--publish"]) == 0
    (url, payload), = h.posts
    assert url.endswith("/repos/owner/repo/pulls/7/reviews")
    assert payload["event"] == "COMMENT" and payload["commit_id"] == HEAD and len(payload["comments"]) == 1


def test_wrong_expected_head_or_changed_head_blocks_posting(monkeypatch):
    h = Harness(monkeypatch, [finding("app/views.py", 12)])
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", OTHER, "--publish"]) == 2
    built = publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="scanner", fix=False)
    h.head = OTHER  # PR updated between analysis and posting
    out = publisher.send_review(built, confirm=True)
    assert out["published"] is False and any("head changed" in r for r in out["reasons"]) and h.posts == []


def test_already_commented_findings_are_not_posted_again(monkeypatch):
    f = finding("app/views.py", 12)
    from security_agent.github.review import finding_marker
    bot = {"user": {"login": "github-actions[bot]"}, "body": finding_marker(f) + "\nold"}
    spoof = {"user": {"login": "pr-author"}, "body": finding_marker(f)}
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    Harness(monkeypatch, [f], existing=[spoof])
    built = publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="scanner", fix=False)
    assert built["preview"]["inline"]  # a marker from someone else does not suppress the finding
    Harness(monkeypatch, [f], existing=[bot])
    built = publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="scanner", fix=False)
    assert built["preview"]["inline"] == [] and built["preview"]["publishable"] is False


def test_mock_results_are_never_published(monkeypatch):
    h = Harness(monkeypatch, [finding("app/views.py", 12)])
    import security_agent.pipeline as pipeline
    monkeypatch.setattr(pipeline, "run_mode", lambda *a, **k: result([finding("app/views.py", 12)], illustrative=True))
    built = publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="scanner", fix=False)
    assert publisher.send_review(built, confirm=True)["published"] is False and h.posts == []


def test_invalid_arguments_are_rejected(monkeypatch):
    Harness(monkeypatch, [])
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", "not-a-sha"]) == 2
    with pytest.raises(publisher.PublishError):
        publisher.build_review("../x", 7, expected_head=None, mode="scanner", fix=False)


def test_git_metadata_is_never_extracted_and_odd_names_do_not_crash(tmp_path):
    """Review S1/S4: no .git paths (git config filters could run commands); OSError per member is skipped."""
    blob = _tarball([("o-r-x/.git/config", "file", b"[filter \"x\"]\n\tclean = touch PWNED\n"),
                     ("o-r-x/sub/.GIT/hooks/pre-commit", "file", b"x"), ("o-r-x/app/a.py", "file", b"a\n"),
                     ("o-r-x/app/" + "n" * 300 + ".py", "file", b"b\n"),
                     ("o-r-x/app/clash", "file", b"f"), ("o-r-x/app/clash/inner.py", "file", b"c\n")])
    skipped = []
    written = publisher.extract_tarball(blob, tmp_path, skipped=skipped)
    assert "app/a.py" in written and not any(".git" in w.lower() for w in written)
    assert not (tmp_path / ".git").exists() and skipped  # long name and clash were skipped, no crash


def test_only_changed_project_folders_are_analysed_and_missing_files_are_reported(tmp_path):
    assert publisher.analysis_roots(["examples/demo_invoice_app/app/export.py", "app/views.py", "setup.py"]) == \
        ["app", "examples/demo_invoice_app", "setup.py"]
    blob = _tarball([("o-r-x/app/views.py", "file", b"x\n"), ("o-r-x/evaluation/cases/vuln.py", "file", b"y\n")])
    assert publisher.extract_tarball(blob, tmp_path, roots=["app"]) == ["app/views.py"]


def test_changed_file_missing_from_tarball_is_listed_as_not_analysed(monkeypatch):
    h = Harness(monkeypatch, [finding("app/views.py", 12)])
    built = publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="scanner", fix=False)
    assert built["preview"].get("not_analysed")  # fixture PR changes more .py files than the tarball holds
    assert "Not analysed" in built["preview"]["payload"]["body"]
    assert publisher.send_review(built, confirm=True)["published"] is True and len(h.posts) == 1


def test_publish_requires_expected_head_and_forks_never_get_the_model(monkeypatch):
    Harness(monkeypatch, [finding("app/views.py", 12)])
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--publish"]) == 2
    from security_agent.config import Settings
    import dataclasses
    s = dataclasses.replace(Settings.from_env(), provider="openai_compatible")
    with pytest.raises(publisher.PublishError, match="fork"):
        publisher.build_review("owner/repo", 7, expected_head=HEAD, mode="combined", fix=False, settings=s)


def test_failed_run_reason_is_printed_without_secrets(monkeypatch, capsys):
    """A failed analysis must say why in the CI log, without leaking the model key or a token."""
    import security_agent.pipeline as pipeline

    Harness(monkeypatch, [])
    monkeypatch.setenv("OPENAI_API_KEY", "plain-secret-value-123")
    failed = result([], status="failed")
    failed.status_detail = "every investigation failed with a model error"
    failed.errors = ["401 Unauthorized: Incorrect API key provided: plain-secret-value-123",
                     "auth header Bearer abc.def.ghi rejected", "key sk-proj-AAAAAAAAAAAAAAAA invalid"]
    monkeypatch.setattr(pipeline, "run_mode", lambda snap, mode, settings, *a, **k: failed)
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", HEAD, "--publish"]) == 0
    out = capsys.readouterr().out
    assert "every investigation failed with a model error" in out and "401 Unauthorized" in out
    assert "plain-secret-value-123" not in out and "abc.def.ghi" not in out and "sk-proj-AAAA" not in out
    assert out.count("[redacted]") >= 3 and "nothing publishable" in out


def test_analysis_uses_the_pr_changed_line_scope(monkeypatch):
    """The agent must see the PR scope, so a limited budget is spent on the change, not on unrelated files."""
    import security_agent.pipeline as pipeline

    from security_agent.github.scope import ChangedFileScope

    Harness(monkeypatch, [])
    seen = {}

    def fake_run_mode(snap, mode, settings, *a, **k):
        seen["snap"] = snap
        return result([])

    monkeypatch.setattr(pipeline, "run_mode", fake_run_mode)
    assert publisher.main(["--repo", "owner/repo", "--pr", "7", "--expected-head", HEAD]) == 0
    snap = seen["snap"]
    assert snap.pr_scope_status == "ok" and snap.source_kind == "github_pr" and snap.head_sha == HEAD
    assert "app/views.py" in snap.changed_files and snap.pr_number == 7
    scope = ChangedFileScope.from_snapshot(snap)
    assert scope is not None and "app/views.py" in scope.python_files
