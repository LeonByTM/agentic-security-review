"""Publish the review of a pull request as GitHub review comments (lecturer's integration goal).

`python -m security_agent.publisher --repo owner/name --pr N [--expected-head SHA] [--mode combined] [--fix]
                                    [--publish]`

Without `--publish` (default) nothing is sent: the validated review payload is printed. This is the ONLY module
with a write path; the `security_agent.github` package stays read-only (enforced by tests).

Flow (each step must succeed, otherwise nothing is posted):
 1. read the PR (GET); with `--expected-head`, its head SHA must equal it (the commit the trigger was for);
 2. download that commit as a tarball (GET) and extract it as data: regular files only, size/count limits,
    no links, nothing executed; analyse it with the normal pipeline (`--mode scanner|combined`);
 3. with `--fix`: for each confirmed finding propose a patch and verify it in the sandbox (SEC-016/017); only
    VERIFIED patches become GitHub suggested changes (on Linux runners there is no sandbox, so none are);
 4. skip findings the bot already commented on (markers in the bot's own comments only);
 5. build the payload from the validated result, re-check the PR head, `publish_preconditions` must be empty;
 6. POST one review (`event: COMMENT`, never APPROVE/REQUEST_CHANGES, never merges).
Token: GITHUB_TOKEN (needs pull-requests: write for --publish; read access otherwise).
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from .config import Settings
from .github.pr import API, _get, fetch_pr_context
from .github.review import build_pr_review_preview, extract_markers, publish_preconditions
from .github.scope import ChangedFileScope

MAX_TARBALL_BYTES = 50_000_000
MAX_MEMBERS = 5000
MAX_MEMBER_BYTES = 2_000_000
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class PublishError(RuntimeError):
    pass


def _request(url: str, *, data: bytes | None = None, accept: str = "application/vnd.github+json",
             timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"Accept": accept, "User-Agent": "agentic-security-review",
                                                          "X-GitHub-Api-Version": "2022-11-28"})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
        return resp.read(MAX_TARBALL_BYTES + 1)


def extract_tarball(blob: bytes, dest: Path, roots: list[str] | None = None,
                    skipped: list[str] | None = None) -> list[str]:
    """Extract a GitHub tarball as data: regular files only, top folder stripped, limits enforced.

    Never extracts `.git` paths (git config/attributes could otherwise run commands when git is used on
    the tree), links or devices. With `roots`, only files under those directories are extracted. Members
    that are skipped for size or an unusable name are appended to `skipped`.
    """
    skipped = skipped if skipped is not None else []
    seen: set[str] = set()
    if len(blob) > MAX_TARBALL_BYTES:
        raise PublishError("tarball too large")
    written = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            raise PublishError("tarball has too many entries")
        for m in members:
            parts = Path(m.name).parts[1:]  # strip "<owner>-<repo>-<sha>/"
            if not parts or not m.isfile():
                continue  # directories are created as needed; links/devices are never extracted
            rel = Path(*parts)
            if rel.is_absolute() or ".." in rel.parts or any(p.lower() == ".git" for p in rel.parts):
                continue
            posix = rel.as_posix()
            if roots is not None and not any(posix == r or posix.startswith(r.rstrip("/") + "/") for r in roots):
                continue
            if m.size > MAX_MEMBER_BYTES or posix.lower() in seen:
                skipped.append(posix)
                continue
            try:
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(m)
                if src is None:
                    continue
                target.write_bytes(src.read(MAX_MEMBER_BYTES))
            except OSError:  # name too long, file/directory clash, ...
                skipped.append(posix[:200])
                continue
            seen.add(posix.lower())
            written.append(posix)
    return written


def analysis_roots(changed_py: list[str]) -> list[str]:
    """Folders to analyse: the top two path levels of every changed Python file (the project the change
    belongs to), so a PR to one example app is not reviewed against the whole repository."""
    roots = set()
    for f in changed_py:
        parts = Path(f).parts
        roots.add("/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) == 2 else f))
    return sorted(roots)


def _bot_login(explicit: str | None) -> str:
    if explicit:
        return explicit
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return "github-actions[bot]"
    try:
        return str(_get(f"{API}/user")["login"])
    except Exception:
        return "github-actions[bot]"


def _existing_markers(owner: str, repo: str, number: int, bot: str) -> set[str]:
    items: list = []
    for kind in ("comments", "reviews"):
        for page in range(1, 11):
            batch = _get(f"{API}/repos/{owner}/{repo}/pulls/{number}/{kind}?per_page=100&page={page}")
            items += batch
            if len(batch) < 100:
                break
    return extract_markers(items, bot_login=bot)


_SECRET_LIKE_RE = re.compile(r"(sk-[A-Za-z0-9_-]{6,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|"
                             r"Bearer\s+\S+)")


def _scrub(text: object, limit: int = 300) -> str:
    """Run-failure text for the CI log: known secret values and key-like strings removed, length capped."""
    out = str(text or "")
    for name in ("OPENAI_API_KEY", "GITHUB_TOKEN"):
        value = os.environ.get(name, "")
        if len(value) >= 8:
            out = out.replace(value, "[redacted]")
    return _SECRET_LIKE_RE.sub("[redacted]", out)[:limit]


def build_review(repo: str, number: int, *, expected_head: str | None, mode: str, fix: bool,
                 bot_login: str | None = None, settings: Settings | None = None) -> dict:
    """Analyse the PR head and return the (validated, unsent) review preview plus context."""
    if not _REPO_RE.match(repo) or any(part in (".", "..") or part.startswith(".") for part in repo.split("/")):
        raise PublishError("invalid --repo (owner/name)")
    owner, name = repo.split("/")
    ctx = fetch_pr_context(owner, name, number)
    if expected_head and ctx.head_sha != expected_head:
        raise PublishError("PR head is not the commit this run was triggered for (PR updated?)")
    settings = settings or Settings.from_env()
    if ctx.is_fork and settings.provider != "mock":
        raise PublishError("fork PRs are reviewed with scanners only (no model key for fork code)")
    changed_py = [f.filename for f in ctx.python_files()]
    if not changed_py:
        raise PublishError("the PR changes no Python files")
    roots = analysis_roots(changed_py)
    work = Path(tempfile.mkdtemp(prefix="publish-"))
    try:
        src = work / "src"
        src.mkdir()
        blob = _request(f"{API}/repos/{owner}/{name}/tarball/{ctx.head_sha}")
        skipped: list[str] = []
        written = extract_tarball(blob, src, roots, skipped)
        if not written:
            raise PublishError("PR head tarball contained no files in the changed folders")
        missing = sorted(set(changed_py) - set(written))  # e.g. export-ignore, too large, unusable name
        from .pipeline import run_mode
        from .snapshot import snapshot_local
        from .snapshot import pr_scope_metadata
        snap = snapshot_local(src, PROJECT_ROOT / ".devstate" / "snapshots", settings.limits)
        # SEC-013 scope: the tarball is exactly ctx.head_sha (checked above), so the PR's changed lines can
        # be used to investigate the change first and leave unrelated candidates out (no second API call).
        for key, value in pr_scope_metadata(owner, name, number, ctx.head_sha, fetch=lambda *_: ctx).items():
            setattr(snap, key, value)
        snap.source_kind = "github_pr"
        snap.head_sha = ctx.head_sha
        res = run_mode(snap, mode, settings)
        if fix:
            res = _with_verified_fixes(res, snap.root, settings)
        scope = ChangedFileScope.from_pr_context(ctx)
        markers = _existing_markers(owner, name, number, _bot_login(bot_login))
        preview = build_pr_review_preview(res, scope, ctx.head_sha, existing_markers=markers)
        if missing:
            from .github.review import sanitize_text
            note = ("\n\n**Not analysed** (changed in this PR but missing from the downloaded commit, too large or "
                    "with an unusable name): " + ", ".join(f"`{sanitize_text(m, 120, single_line=True)}`"
                                                            for m in missing[:20]))
            preview["payload"]["body"] = (preview["payload"]["body"] + note)[:60000]
            preview["not_analysed"] = missing
        return {"preview": preview, "scope": scope, "owner": owner, "repo": name, "number": number,
                "head_sha": ctx.head_sha, "mode": mode, "run_status": res.status,
                "run_detail": _scrub(res.status_detail), "run_errors": [_scrub(e) for e in res.errors[:5]]}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _with_verified_fixes(res, root: str, settings: Settings):
    from .llm import make_backend
    from .patch_verify import verify_with_generated_test, with_verification
    from .remediation import propose_patch, with_patch
    if res.illustrative:
        return res
    backend = make_backend(settings)
    out = []
    for f in res.findings:
        if f.status.value == "confirmed":
            p = propose_patch(f, root, backend)
            if p.status == "proposed":
                v = verify_with_generated_test(f, root, p, backend)
                f = with_verification(with_patch(f, p), v, p)
        out.append(f)
    return res.model_copy(update={"findings": out})


def send_review(built: dict, *, confirm: bool) -> dict:
    """POST the review if and only if every precondition holds. Returns {"published": bool, ...}."""
    preview, scope = built["preview"], built["scope"]
    current = fetch_pr_context(built["owner"], built["repo"], built["number"]).head_sha  # re-check right before
    reasons = publish_preconditions(preview, confirm=confirm, token=os.environ.get("GITHUB_TOKEN"),
                                    current_head_sha=current, scope=scope)
    if reasons:
        return {"published": False, "reasons": reasons}
    body = json.dumps(preview["payload"]).encode()
    raw = _request(f"{API}/repos/{built['owner']}/{built['repo']}/pulls/{built['number']}/reviews", data=body)
    resp = json.loads(raw.decode() or "{}")
    return {"published": True, "review_id": resp.get("id"), "url": resp.get("html_url")}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Review a GitHub PR and (with --publish) post the review.")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--pr", type=int, required=True)
    ap.add_argument("--expected-head", help="40-hex commit the trigger was for (CI)")
    ap.add_argument("--mode", choices=["scanner", "combined"], default="scanner")
    ap.add_argument("--fix", action="store_true", help="propose and sandbox-verify patches (suggested changes)")
    ap.add_argument("--bot-login", help="login whose earlier comments count for duplicate suppression")
    ap.add_argument("--publish", action="store_true", help="actually post the review (default: preview only)")
    ap.add_argument("--out", help="write the preview JSON here")
    a = ap.parse_args(argv)
    if (a.expected_head is not None or a.publish) and not _SHA_RE.match(a.expected_head or ""):
        print("--publish needs a valid --expected-head (40-hex commit)")
        return 2
    try:
        built = build_review(a.repo, a.pr, expected_head=a.expected_head, mode=a.mode, fix=a.fix,
                             bot_login=a.bot_login)
    except (PublishError, ValueError) as exc:
        print(f"not published: {exc}")
        return 2
    prev = built["preview"]
    summary = {k: prev[k] for k in ("inline", "file_level", "summary_only", "suggestions", "patch_diffs",
                                    "blocking_reasons", "publishable")}
    if a.out:
        Path(a.out).write_text(json.dumps(prev, indent=2))
    print(json.dumps({"mode": built["mode"], "run_status": built["run_status"],
                      "run_detail": built.get("run_detail", ""), "run_errors": built.get("run_errors", []),
                      **summary}, indent=2))
    if not a.publish:
        print("preview only (pass --publish to post)")
        return 0
    if not prev["publishable"]:
        print("nothing publishable (no new findings in scope, or blocked)")
        return 0
    out = send_review(built, confirm=True)
    print(json.dumps(out, indent=2))
    return 0 if out["published"] else 1


if __name__ == "__main__":
    sys.exit(main())
