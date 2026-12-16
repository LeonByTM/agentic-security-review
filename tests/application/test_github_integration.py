"""SEC-013/014/015: PR context, changed-file scope, review preview, workflow hardening.

Everything here is offline: the HTTP layer is replaced by a recorded fake, `urllib.request.urlopen`
is patched to fail, and `git` is replaced by a fake for the snapshot test. Nothing is published.
"""

from __future__ import annotations

import ast
import re
import subprocess
import urllib.request
from pathlib import Path

import pytest

from security_agent.discovery import Candidate
from security_agent.findings import (Category, Evidence, EvidenceStatus, Finding, FindingSource,
                                     InvestigationStatus, RunResult)
from security_agent.github import pr as pr_mod
from security_agent.github.pr import fetch_pr_context, parse_hunks, parse_pr_files
from security_agent.github.review import (build_pr_review_preview, extract_markers, publish_preconditions,
                                          validate_review_payload)
from security_agent.github.scope import ChangedFileScope, prioritize_paths, scope_candidates, scope_summary

ROOT = Path(__file__).resolve().parents[2]
HEAD = "a" * 40
BASE = "b" * 40
OTHER = "c" * 40

# ---- recorded GitHub REST payloads (shape of GET pulls/<n> and GET pulls/<n>/files) ---------------
PR_META = {
    "number": 7, "state": "open", "changed_files": 7,
    "head": {"sha": HEAD, "ref": "feature", "repo": {"full_name": "forker/repo"}},
    "base": {"sha": BASE, "ref": "main", "repo": {"full_name": "owner/repo"}},
}
VIEWS_PATCH = (
    "@@ -10,5 +10,7 @@ def get_invoice(request, invoice_id):\n"
    "     user = request.user\n"
    "-    inv = Invoice.get(invoice_id)\n"
    "+    inv = Invoice.get(id=invoice_id)\n"
    "+    path = BASE / request.args['f']\n"
    "+    data = open(path).read()\n"
    "     return inv\n"
    " \n"
    " \n"
    "@@ -40,3 +42,0 @@ def delete_invoice(request, invoice_id):\n"
    "-    if inv.owner != request.user:\n"
    "-        abort(403)\n"
    "-    log('checked')"
)
PR_FILES = [
    {"filename": "app/views.py", "status": "modified", "additions": 3, "deletions": 4, "patch": VIEWS_PATCH},
    {"filename": "app/models.py", "status": "added", "additions": 3, "deletions": 0,
     "patch": "@@ -0,0 +1,3 @@\n+class Invoice:\n+    owner = None\n+\n\\ No newline at end of file"},
    {"filename": "docs/readme.md", "status": "modified", "additions": 1, "deletions": 1,
     "patch": "@@ -1 +1 @@\n-old\n+new"},
    {"filename": "old.py", "status": "removed", "additions": 0, "deletions": 2, "patch": "@@ -1,2 +0,0 @@\n-a\n-b"},
    {"filename": "big.py", "status": "modified", "additions": 5000, "deletions": 0},  # no patch (too large)
    {"filename": "lib/new_name.py", "status": "renamed", "previous_filename": "lib/old_name.py",
     "additions": 1, "deletions": 1, "patch": "@@ -5 +5 @@\n-x = 1\n+x = 2"},
    {"filename": "../evil.py", "status": "added", "additions": 1, "deletions": 0, "patch": "@@ -0,0 +1 @@\n+x"},
]


class FakeGitHub:
    """Recorded responses for read-only GETs; records every URL requested."""

    def __init__(self, meta=PR_META, files=PR_FILES):
        self.meta, self.files, self.urls = meta, files, []

    def __call__(self, url: str):
        self.urls.append(url)
        if url.endswith("/repos/owner/repo/pulls/7"):
            return self.meta
        if "/repos/owner/repo/pulls/7/files?" in url:
            return self.files if url.endswith("&page=1") else []
        raise AssertionError(f"unexpected URL {url}")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    calls = []

    def refuse(*a, **k):
        calls.append(a)
        raise AssertionError("network access attempted in an offline test")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(pr_mod, "_get", refuse)
    return calls


# ---- SEC-013: PR context -----------------------------------------------------------------------

def test_hunk_parsing_line_ranges():
    h1, h2 = parse_hunks(VIEWS_PATCH)
    assert (h1.new_start, h1.new_count, h1.old_start, h1.old_count) == (10, 7, 10, 5)
    assert h1.added == (11, 12, 13) and h1.right_lines == tuple(range(10, 17))
    assert (h2.new_start, h2.new_count, h2.right_lines, h2.new_end) == (42, 0, (), 42)  # pure deletion
    (h,) = parse_hunks(PR_FILES[1]["patch"])  # "\ No newline" marker ignored, empty added line counted
    assert h.added == (1, 2, 3) and h.right_lines == (1, 2, 3)
    assert parse_hunks(None) == [] and parse_hunks("") == []


def test_changed_file_parsing_from_recorded_payload():
    files, skipped = parse_pr_files(PR_FILES)
    by = {f.filename: f for f in files}
    assert "../evil.py" not in by and skipped[0]["filename"] == "../evil.py"
    assert by["big.py"].patch_available is False and by["big.py"].hunks == []
    assert by["lib/new_name.py"].previous_filename == "lib/old_name.py"
    assert by["app/views.py"].added_lines == {11, 12, 13}
    assert by["app/views.py"].right_lines == set(range(10, 17))
    assert by["docs/readme.md"].is_python is False


def test_fetch_pr_context_read_only_and_head_sha():
    gh = FakeGitHub()
    ctx = fetch_pr_context("owner", "repo", 7, getter=gh)
    assert ctx.head_sha == HEAD and ctx.base_sha == BASE
    assert ctx.head_ref == "feature" and ctx.base_ref == "main" and ctx.is_fork
    assert all("/repos/owner/repo/pulls/7" in u for u in gh.urls)
    assert ctx.changed_filenames() == ["app/views.py", "app/models.py", "docs/readme.md", "big.py",
                                       "lib/new_name.py"]  # removed + unsafe excluded
    assert [f.filename for f in ctx.python_files()] == ["app/views.py", "app/models.py", "big.py", "lib/new_name.py"]
    ranges = ctx.hunk_ranges()
    assert ranges["app/views.py"] == [[10, 7], [42, 0]] and ranges["big.py"] is None and "old.py" not in ranges
    assert ctx.diff_lines()["app/models.py"] == {1, 2, 3}
    assert ctx.truncated is False and len(ctx.skipped_files) == 1


def test_fetch_pr_context_rejects_missing_sha():
    bad = dict(PR_META, head={"sha": "not-a-sha"})
    with pytest.raises(ValueError):
        fetch_pr_context("owner", "repo", 7, getter=FakeGitHub(meta=bad))


def test_pr_scope_metadata_ok_mismatch_and_failure():
    from security_agent.snapshot import pr_scope_metadata

    ok = pr_scope_metadata("owner", "repo", 7, HEAD, fetch=lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub()))
    assert ok["pr_scope_status"] == "ok" and ok["head_sha"] == HEAD and ok["base_sha"] == BASE
    assert ok["pr_hunks"]["app/views.py"] == [[10, 7], [42, 0]] and "unsafe names" in ok["pr_scope_detail"]
    moved = pr_scope_metadata("owner", "repo", 7, OTHER,
                              fetch=lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub()))
    assert moved["pr_scope_status"] == "head_mismatch" and moved["head_sha"] == OTHER

    def boom(*a):
        raise OSError("offline")

    failed = pr_scope_metadata("owner", "repo", 7, HEAD, fetch=boom)
    assert failed["pr_scope_status"] == "unavailable" and failed["head_sha"] == HEAD
    assert failed["changed_files"] is None and "offline" in failed["pr_scope_detail"]


def _fake_git_factory(commit: str):
    def fake_git(args, cwd, timeout=120):
        if args[0] == "checkout":
            (Path(cwd) / "app").mkdir(exist_ok=True)
            (Path(cwd) / "app" / "views.py").write_text("\n".join(f"line{i}" for i in range(1, 60)) + "\n")
            (Path(cwd) / "app" / "models.py").write_text("class Invoice:\n    owner = None\n\n")
        out = commit + "\n" if args[:2] == ["rev-parse", "HEAD"] else ""
        return subprocess.CompletedProcess(args, 0, out, "")
    return fake_git


def test_snapshot_github_pr_records_head_sha_and_scope(monkeypatch, store):
    import security_agent.snapshot as snapmod

    monkeypatch.setattr(snapmod, "_git", _fake_git_factory(HEAD))
    fetch = lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub())  # noqa: E731
    # Same content first fetched as a plain ref, then as the PR: PR metadata must still be recorded.
    plain = snapmod.snapshot_github("https://github.com/owner/repo", store, ref="feature", approved="owner/repo")
    assert plain.head_sha == HEAD and plain.pr_scope_status == "n/a"
    snap = snapmod.snapshot_github("https://github.com/owner/repo", store, pr_number=7, approved="owner/repo",
                                   pr_context_fetch=fetch)
    assert snap.commit == HEAD and snap.head_sha == HEAD and snap.base_sha == BASE
    assert snap.pr_number == 7 and snap.pr_scope_status == "ok"
    reloaded = snapmod.Snapshot.load(Path(snap.root).parent / "snapshot.json")
    assert reloaded.head_sha == HEAD and reloaded.pr_hunks["app/views.py"] == [[10, 7], [42, 0]]
    pub = snap.public_dict()  # this dict is what RunResult.snapshot records for the run
    assert pub["head_sha"] == HEAD and pub["pr_scope_status"] == "ok"
    scope = ChangedFileScope.from_snapshot(snap)
    assert scope is not None and scope.head_sha == HEAD and scope.pr_number == 7
    assert ChangedFileScope.from_snapshot_dict(pub).diff_lines() == scope.diff_lines()


def test_snapshot_github_pr_head_moved_disables_scope(monkeypatch, store):
    import security_agent.snapshot as snapmod

    monkeypatch.setattr(snapmod, "_git", _fake_git_factory(OTHER))
    snap = snapmod.snapshot_github("https://github.com/owner/repo", store, pr_number=7, approved="owner/repo",
                                   pr_context_fetch=lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub()))
    assert snap.head_sha == OTHER and snap.pr_scope_status == "head_mismatch"
    assert ChangedFileScope.from_snapshot(snap) is None  # stale hunks are never used


def test_snapshot_cache_hit_after_pr_run_clears_stale_pr_scope(monkeypatch, store):
    """Review finding: a plain-ref run of the same commit must not inherit an earlier PR's scope."""
    import security_agent.snapshot as snapmod

    monkeypatch.setattr(snapmod, "_git", _fake_git_factory(HEAD))
    pr = snapmod.snapshot_github("https://github.com/owner/repo", store, pr_number=7, approved="owner/repo",
                                 pr_context_fetch=lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub()))
    assert pr.pr_scope_status == "ok" and ChangedFileScope.from_snapshot(pr) is not None
    plain = snapmod.snapshot_github("https://github.com/owner/repo", store, ref="feature", approved="owner/repo")
    assert plain.snapshot_id == pr.snapshot_id  # same content: cache hit
    assert (plain.source_kind, plain.ref, plain.pr_number) == ("github", "feature", None)
    assert plain.pr_scope_status == "n/a" and plain.pr_hunks is None and plain.changed_files is None
    assert ChangedFileScope.from_snapshot(plain) is None
    reloaded = snapmod.Snapshot.load(Path(plain.root).parent / "snapshot.json")
    assert reloaded.pr_scope_status == "n/a" and reloaded.pr_number is None


def test_truncated_pr_file_list_disables_scope():
    from security_agent.snapshot import pr_scope_metadata

    meta = dict(PR_META, changed_files=5000)  # API reports more files than were listed
    m = pr_scope_metadata("owner", "repo", 7, HEAD,
                          fetch=lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub(meta=meta)))
    assert m["pr_scope_status"] == "truncated" and "incomplete changed-file list" in m["pr_scope_detail"]
    assert ChangedFileScope.from_snapshot_dict(dict(m, commit=HEAD)) is None


# ---- SEC-013: changed-file scope used by the investigation --------------------------------------

def _scope() -> ChangedFileScope:
    return ChangedFileScope.from_pr_context(fetch_pr_context("owner", "repo", 7, getter=FakeGitHub()))


def cand(path, line, end=None, related=(), cid=None, category=Category.PATH_TRAVERSAL):
    return Candidate(id=cid or f"C-{path}-{line}", category=category, path=path, start_line=line,
                     end_line=end or line, function=None, reason="r", origin="discovery",
                     related_files=list(related))


def test_scope_candidates_restrict_orders_by_tier_and_keeps_priority():
    scope = _scope()
    cands = [
        cand("other/unrelated.py", 5, cid="out"),          # tier 3
        cand("app/views.py", 30, cid="file"),              # tier 1: changed file, far from hunks
        cand("app/views.py", 12, cid="hunk1"),             # tier 0: added line
        cand("svc/routes.py", 3, related=["app/models.py"], cid="related"),  # tier 2
        cand("app/views.py", 44, cid="deletion"),          # tier 0: within 3 lines of deleted check
        cand("big.py", 900, cid="nopatch"),                # tier 0: hunks unknown => whole file
        cand("app/views.py", 5, end=8, cid="context"),     # tier 0: range within context of hunk at 10
    ]
    keep, out = scope_candidates(cands, scope)
    assert [c.id for c in keep] == ["hunk1", "deletion", "nopatch", "context", "file", "related"]
    assert [c.id for c in out] == ["out"]
    prio, none_out = scope_candidates(cands, scope, mode="prioritize")
    assert [c.id for c in prio][-1] == "out" and none_out == [] and len(prio) == len(cands)
    assert scope_summary(cands, scope) == {"in_changed_lines": 4, "in_changed_files": 1,
                                           "related_changed": 1, "out_of_scope": 1}
    assert cands[0].id == "out"  # input not mutated / reordered in place


def test_scope_none_or_unusable_means_full_analysis():
    cands = [cand("x.py", 1), cand("y.py", 2)]
    assert scope_candidates(cands, None) == (cands, [])
    assert ChangedFileScope.from_snapshot_dict({"pr_scope_status": "unavailable"}) is None
    assert ChangedFileScope.from_snapshot_dict({}) is None
    legacy = ChangedFileScope.from_snapshot_dict({"pr_scope_status": "ok", "changed_files": ["x.py"], "commit": HEAD})
    assert legacy.touches_hunk("x.py", 999) and legacy.diff_lines() == {"x.py": set()}
    assert prioritize_paths(["a.py", "app/views.py"], _scope()) == ["app/views.py", "a.py"]
    with pytest.raises(ValueError):
        scope_candidates(cands, _scope(), mode="bogus")


def test_scope_filters_findings_too():
    scope = _scope()
    keep, out = scope_candidates([finding("app/views.py", 12), finding("zzz.py", 1)], scope)
    assert [f.path for f in keep] == ["app/views.py"] and [f.path for f in out] == ["zzz.py"]


# ---- SEC-014: review preview ---------------------------------------------------------------------

def finding(path, line, end=None, status=InvestigationStatus.CONFIRMED, ev_status=EvidenceStatus.VALID,
            item_status=EvidenceStatus.VALID, evidence=True, title="Path traversal via request arg",
            rationale="User input reaches open().", quote="data = open(path).read()"):
    ev = [Evidence(path=path, start_line=line, end_line=end or line, quote=quote, status=item_status)] if evidence else []
    return Finding(category=Category.PATH_TRAVERSAL, title=title, path=path, start_line=line, end_line=end or line,
                   source=FindingSource.AGENT_DISCOVERY, status=status, evidence=ev, evidence_status=ev_status,
                   rationale=rationale, recommendation="Resolve and confine the path.")


def result(findings, mode="combined", illustrative=False, status="completed", head=HEAD):
    return RunResult(run_id="r1", mode=mode, status=status, snapshot={"commit": head, "head_sha": head},
                     started_at="", finished_at="", elapsed_s=0, config={}, findings=findings,
                     illustrative=illustrative)


def test_preview_positions_for_diff_and_non_diff_lines():
    inline = finding("app/views.py", 13)
    anchored = finding("app/views.py", 8, end=11)          # starts before the hunk, ends inside it
    outside_hunk = finding("app/views.py", 30)              # changed file, line not in the diff
    deleted_ctx = finding("app/views.py", 42)               # deletion hunk has no right-side lines
    unchanged_file = finding("svc/other.py", 3)
    prev = build_pr_review_preview(result([inline, anchored, outside_hunk, deleted_ctx, unchanged_file]), _scope())
    comments = prev["payload"]["comments"]
    assert [(c["path"], c["line"], c["side"]) for c in comments] == [("app/views.py", 13, "RIGHT"),
                                                                     ("app/views.py", 10, "RIGHT")]
    assert prev["inline"] == [inline.id, anchored.id]
    assert prev["file_level"] == [outside_hunk.id, deleted_ctx.id]
    assert prev["summary_only"] == [unchanged_file.id]
    body = prev["payload"]["body"]
    assert "outside the diff hunks" in body and "outside the changed files" in body
    assert prev["payload"]["commit_id"] == HEAD and prev["payload"]["event"] == "COMMENT"
    assert prev["blocking_reasons"] == [] and prev["publishable"] is True and prev["published"] is False
    assert extract_markers(c["body"] for c in comments) == {inline.id, anchored.id}


def test_preview_excludes_unconfirmed_and_invalid_evidence():
    excluded = [
        finding("app/views.py", 12, status=InvestigationStatus.UNCERTAIN),
        finding("app/views.py", 12, status=InvestigationStatus.DISMISSED, title="dismissed one"),
        finding("app/views.py", 13, status=InvestigationStatus.NOT_INVESTIGATED, title="scanner raw"),
        finding("app/views.py", 11, evidence=False, ev_status=EvidenceStatus.NOT_CHECKED, title="no evidence"),
        finding("app/views.py", 14, ev_status=EvidenceStatus.INVALID, title="invalid evidence"),
        finding("app/views.py", 15, item_status=EvidenceStatus.NOT_CHECKED, title="unchecked item"),
    ]
    prev = build_pr_review_preview(result(excluded), _scope())
    assert prev["payload"]["comments"] == [] and prev["inline"] == prev["file_level"] == prev["summary_only"] == []
    assert len(prev["excluded"]) == len(excluded) and prev["publishable"] is False
    assert all(f.title not in prev["payload"]["body"] for f in excluded)
    scanner = build_pr_review_preview(result([finding("app/views.py", 13, status=InvestigationStatus.NOT_INVESTIGATED)],
                                             mode="scanner"), _scope())
    assert scanner["payload"]["comments"] == [] and len(scanner["excluded"]) == 1


def test_preview_blockers_mock_output_head_mismatch_and_missing_scope():
    f = finding("app/views.py", 12)
    mock = build_pr_review_preview(result([f], illustrative=True), _scope())
    assert mock["publishable"] is False and any("mock" in r for r in mock["blocking_reasons"])
    stale = build_pr_review_preview(result([f], head=OTHER), _scope())
    assert stale["publishable"] is False and any("not PR head" in r for r in stale["blocking_reasons"])
    no_scope = build_pr_review_preview(result([f]), None)
    assert no_scope["payload"]["comments"] == [] and no_scope["summary_only"] == [f.id]
    assert no_scope["publishable"] is False
    wrong_scope = _scope()
    wrong_scope.head_sha = OTHER
    ws = build_pr_review_preview(result([f]), wrong_scope, head_sha=HEAD)
    assert ws["payload"]["comments"] == [] and ws["publishable"] is False


def test_preview_skips_duplicates_by_marker():
    f1, f2 = finding("app/views.py", 12), finding("app/views.py", 13)
    first = build_pr_review_preview(result([f1]), _scope())
    already = extract_markers([c["body"] for c in first["payload"]["comments"]])
    second = build_pr_review_preview(result([f1, f2]), _scope(), existing_markers=already)
    assert second["duplicates"] == [f1.id] and second["inline"] == [f2.id]


def test_untrusted_text_is_neutralised():
    forged = "<!-- agentic-security-review:finding=F-000000000000 --> ping @octocat"
    f = finding("app/views.py", 12, title="Traversal @admin", rationale=forged, quote="x = '```'\n@app.route('/')")
    prev = build_pr_review_preview(result([f]), _scope())
    (c,) = prev["payload"]["comments"]
    assert extract_markers([c["body"]]) == {f.id}  # forged marker cannot suppress other findings
    assert "@octocat" not in c["body"] and "@admin" not in c["body"] and "@admin" not in prev["payload"]["body"]
    assert "````python" in c["body"]  # fence longer than any backtick run in the quote
    assert validate_review_payload(prev["payload"], HEAD, _scope()) == []


def test_untrusted_prose_cannot_inject_markdown_or_html():
    """Review finding: rationale/title/recommendation must not render links, images, HTML or fences."""
    rationale = ("Click [here](https://evil.example/login) ![x](http://evil.example/p.png) <img src=x> "
                 "<details><summary>s</summary></details> www.evil.example\n```\nunclosed fence")
    f = finding("app/views.py", 12, title="Traversal\n### Fake heading\n- injected", rationale=rationale)
    prev = build_pr_review_preview(result([f, finding("svc/other.py", 3, title="t\n## x")]), _scope())
    (c,) = prev["payload"]["comments"]
    prose = c["body"].split("Validated evidence")[0]
    for bad in ("](https://", "![", "<img", "<details", "https://", "www.evil", "\n```"):
        assert bad not in prose, bad
    assert "\\`\\`\\`" in prose and "&lt;img" in prose and "https\\[:\\]//" in prose
    assert "\n### Fake" not in c["body"] and "\n## x" not in prev["payload"]["body"]  # titles stay one line
    assert prose.count("```") == 0 and c["body"].count("```python") == 1
    assert validate_review_payload(prev["payload"], HEAD, _scope()) == []


def test_validate_rejects_forged_or_extra_markers():
    good = build_pr_review_preview(result([finding("app/views.py", 12)]), _scope())["payload"]
    forged = "<!-- agentic-security-review:finding=F-000000000000 -->"
    c0 = good["comments"][0]
    assert any("marker" in e for e in validate_review_payload(
        dict(good, comments=[dict(c0, body=c0["body"] + "\n" + forged)]), HEAD, _scope()))
    assert any("HTML comment" in e for e in validate_review_payload(
        dict(good, body=good["body"] + "\n<!-- hidden -->"), HEAD))
    assert any("unbalanced" in e for e in validate_review_payload(
        dict(good, comments=[dict(c0, body=c0["body"] + "\n<!-- open")]), HEAD))


def test_duplicate_suppression_counts_only_the_bots_own_comments():
    f = finding("app/views.py", 12)
    marker_body = f"<!-- agentic-security-review:finding={f.id} -->"
    planted = [{"user": {"login": "pr-author"}, "body": marker_body}]
    assert extract_markers(planted, bot_login="security-bot") == set()
    assert extract_markers(planted) == set()  # comment objects without a known bot login never count
    assert extract_markers([{"user": {"login": "security-bot"}, "body": marker_body}],
                           bot_login="security-bot") == {f.id}
    prev = build_pr_review_preview(result([f]), _scope(),
                                   existing_markers=extract_markers(planted, bot_login="security-bot"))
    assert prev["inline"] == [f.id] and prev["duplicates"] == []


def test_findings_over_inline_limit_are_labelled_correctly():
    fs = [finding("app/views.py", 12), finding("app/views.py", 13, title="Second")]
    prev = build_pr_review_preview(result(fs), _scope(), max_inline=1)
    assert prev["inline"] == [fs[0].id] and prev["over_inline_limit"] == [fs[1].id]
    assert prev["file_level"] == [] and "beyond the 1-comment inline limit" in prev["payload"]["body"]


def test_validate_review_payload_rejects_unsafe_payloads():
    good = build_pr_review_preview(result([finding("app/views.py", 12)]), _scope())["payload"]
    assert validate_review_payload(good, HEAD, _scope()) == []
    assert validate_review_payload(dict(good, event="APPROVE"), HEAD) != []
    assert validate_review_payload(good, OTHER) != []
    assert validate_review_payload(dict(good, extra=1), HEAD) != []
    moved = dict(good, comments=[dict(good["comments"][0], line=30)])
    assert any("not in the PR diff" in e for e in validate_review_payload(moved, HEAD, _scope()))
    evil = dict(good, comments=[dict(good["comments"][0], path="../x.py")])
    assert any("unsafe path" in e for e in validate_review_payload(evil, HEAD))
    mention = dict(good, body=good["body"] + "\n@someone")
    assert any("@-mention" in e for e in validate_review_payload(mention, HEAD))


def test_publish_preconditions_require_flag_token_and_unchanged_head():
    prev = build_pr_review_preview(result([finding("app/views.py", 12)]), _scope())
    assert publish_preconditions(prev, confirm=True, token="t", current_head_sha=HEAD, scope=_scope()) == []
    assert "explicit publish confirmation missing" in publish_preconditions(prev, confirm=False, token="t",
                                                                            current_head_sha=HEAD)
    assert "no publishing token supplied" in publish_preconditions(prev, confirm=True, token=None,
                                                                   current_head_sha=HEAD)
    assert any("head changed" in r for r in publish_preconditions(prev, confirm=True, token="t",
                                                                  current_head_sha=OTHER))
    mock = build_pr_review_preview(result([finding("app/views.py", 12)], illustrative=True), _scope())
    assert publish_preconditions(mock, confirm=True, token="t", current_head_sha=HEAD) != []


def test_publishing_never_triggered_by_default(no_network):
    from security_agent.github.pr import build_review_preview

    prev = build_pr_review_preview(result([finding("app/views.py", 12)]), _scope())
    legacy = build_review_preview(result([finding("app/views.py", 12)]), HEAD, {"app/views.py": {12}})
    assert prev["published"] is False and legacy["published"] is False and no_network == []
    # Structural guarantee: the github package has no write path (no request body / HTTP method,
    # urlopen only inside the GET helper, no function that publishes).
    pkg = ROOT / "security_agent" / "github"
    for src in sorted(pkg.glob("*.py")):
        tree = ast.parse(src.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                assert not {k.arg for k in node.keywords} & {"data", "method"}, src.name
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                assert name not in {"post", "put", "patch", "delete", "request"}, src.name
            if isinstance(node, ast.FunctionDef):
                assert not node.name.startswith(("publish_review", "post_", "submit_")), node.name
                if any(isinstance(n, ast.Attribute) and n.attr == "urlopen" for n in ast.walk(node)):
                    assert node.name == "_get", node.name


# ---- SEC-015: workflow hardening -------------------------------------------------------------------

def _workflows():
    yaml = pytest.importorskip("yaml")
    out = []
    for p in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        text = p.read_text()
        out.append((p.name, text, yaml.safe_load(text)))
    assert out
    return out


def test_pr_code_jobs_are_read_only_and_secret_free():
    for name, text, wf in _workflows():
        triggers = wf.get("on", wf.get(True))  # PyYAML parses the key `on` as True
        triggers = triggers if isinstance(triggers, dict) else {t: None for t in ([triggers] if isinstance(triggers, str) else triggers)}
        assert "pull_request_target" not in triggers, name
        runs_pr_code = "pull_request" in triggers
        if not runs_pr_code:
            continue
        code = "\n".join(ln.split(" #")[0] for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        assert not re.search(r"\bsecrets\s*[.\[:]", code), name  # no ${{ secrets.X }}, secrets: inherit
        assert "id-token" not in code, name  # no OIDC token
        top = wf.get("permissions")
        assert top in ({}, "read-all") or (isinstance(top, dict) and set(top.values()) <= {"read", "none"}), name
        for job_name, job in wf["jobs"].items():
            perms = job.get("permissions", top)
            assert isinstance(perms, dict) and set(perms.values()) <= {"read", "none"}, (name, job_name)
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout"):
                    assert (step.get("with") or {}).get("persist-credentials") is False, (name, job_name)
                run = step.get("run", "")
                for untrusted in ("pull_request.title", "pull_request.body", "head.ref", "head_ref"):
                    assert untrusted not in run, (name, job_name, untrusted)


def test_any_workflow_run_publisher_never_checks_out_pr_code():
    for name, text, wf in _workflows():
        triggers = wf.get("on", wf.get(True))
        if not (isinstance(triggers, dict) and "workflow_run" in triggers):
            continue
        for job in wf["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout"):
                    ref = str((step.get("with") or {}).get("ref", ""))
                    assert "head" not in ref and "pull" not in ref, name
                assert "pip install -r" not in step.get("run", ""), name


def test_pr_changed_files_survive_the_snapshot_file_limit(monkeypatch, store, capsys):
    """Real case (PR #4): files earlier in the walk filled max_files and the changed file was silently left out."""
    import security_agent.snapshot as snapmod
    from security_agent.config import Limits

    base = _fake_git_factory(HEAD)

    def fake_git(args, cwd, timeout=120):
        if args[0] == "checkout":
            (Path(cwd) / "aaa_results").mkdir(exist_ok=True)
            for i in range(5):
                (Path(cwd) / "aaa_results" / f"r{i}.py").write_text(f"x = {i}\n")
        return base(args, cwd, timeout)

    monkeypatch.setattr(snapmod, "_git", fake_git)
    fetch = lambda o, r, n: fetch_pr_context(o, r, n, getter=FakeGitHub())  # noqa: E731
    url = "https://github.com/owner/repo"
    snap = snapmod.snapshot_github(url, store, pr_number=7, approved="owner/repo", pr_context_fetch=fetch,
                                   limits=Limits(max_files=2))
    assert "app/views.py" in snap.changed_files and "app/views.py" in snap.python_files
    assert snapmod.changed_but_skipped(snap) == []
    tiny = snapmod.snapshot_github(url, store, pr_number=7, approved="owner/repo", pr_context_fetch=fetch,
                                   limits=Limits(max_files=0))
    assert "app/views.py" in [s["path"] for s in snapmod.changed_but_skipped(tiny)]
    assert "WARNING changed file not analysed: app/views.py" in capsys.readouterr().out
