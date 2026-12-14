"""Read-only PR context and review-comment preview.

* `fetch_pr_context` (SEC-013) returns a `PRContext`: base/head SHA, refs and the changed files with
  their parsed diff hunks, via two read-only REST endpoints (`GET pulls/<n>` and `GET pulls/<n>/files`).
* `fetch_pr_changed_files` / `fetch_pr_head` use the public GitHub REST API (optionally with a
  read-only GITHUB_TOKEN from the environment, never logged).
* All REST access goes through `_get` (GET only). Tests replace it; there is no write path here.
* `build_review_preview` turns findings into a GitHub "create review" payload. Inline comments are
  only produced for lines that are inside the PR diff; other findings go into the summary body.
* Nothing in this module POSTs to GitHub. Publishing is planned (SEC-014) and must be a separate,
  explicitly authorized step that re-checks the head SHA.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from ..findings import Finding, InvestigationStatus, RunResult, validate_relative_path

API = "https://api.github.com"
COMMENT_MARKER = "<!-- agentic-security-review -->"


def _get(url: str, timeout: int = 30):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "User-Agent": "agentic-security-review"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
        return json.loads(resp.read().decode())


def fetch_pr_files(owner: str, repo: str, number: int, max_pages: int = 10,
                   getter: Callable[[str], object] | None = None) -> list[dict]:
    getter = getter or _get
    files = []
    for page in range(1, max_pages + 1):
        batch = getter(f"{API}/repos/{owner}/{repo}/pulls/{number}/files?per_page=100&page={page}")
        files.extend(batch)
        if len(batch) < 100:
            break
    return files


def fetch_pr_changed_files(owner: str, repo: str, number: int) -> list[str]:
    return [f["filename"] for f in fetch_pr_files(owner, repo, number) if f.get("status") != "removed"]


def fetch_pr_head(owner: str, repo: str, number: int) -> str:
    return _get(f"{API}/repos/{owner}/{repo}/pulls/{number}")["head"]["sha"]


def added_lines_from_patch(patch: str | None) -> set[int]:
    """Right-side line numbers present in a unified diff hunk set (added or context lines)."""
    lines: set[int] = set()
    if not patch:
        return lines
    new_line = 0
    for raw in patch.splitlines():
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", raw)
        if m:
            new_line = int(m.group(1))
            continue
        if raw.startswith("-"):
            continue
        if raw.startswith("+") or raw.startswith(" "):
            lines.add(new_line)
            new_line += 1
    return lines


def _comment_body(f: Finding) -> str:
    ev = f.evidence[0] if f.evidence else None
    parts = [COMMENT_MARKER,
             f"**{f.title}** — `{f.category.value}` ({f.cwe or 'n/a'}) · severity **{f.severity.value}** · "
             f"{f.status.value} (confidence {f.confidence.value})", "", f.rationale or f.description]
    if ev:
        parts += ["", f"Evidence `{ev.path}:{ev.start_line}-{ev.end_line}`:", "```python", ev.quote, "```"]
    if f.recommendation:
        parts += ["", f"**Suggested improvement:** {f.recommendation}"]
    parts += ["", "_Automated review. A confirmed finding is evidence-supported, not proof of exploitability._"]
    return "\n".join(parts)


def build_review_preview(result: RunResult, head_sha: str, diff_lines: dict[str, set[int]] | None = None,
                         include_uncertain: bool = False) -> dict:
    """Return {'payload': <GitHub create-review body>, 'summary_only': [...]} — a preview, not a post."""
    wanted = {InvestigationStatus.CONFIRMED} | ({InvestigationStatus.UNCERTAIN} if include_uncertain else set())
    if result.mode == "scanner":
        selected = list(result.findings)
    else:
        selected = [f for f in result.findings if f.status in wanted]
    comments, summary_only = [], []
    for f in selected:
        in_diff = diff_lines is None or f.start_line in diff_lines.get(f.path, set())
        if in_diff and diff_lines is not None:
            comments.append({"path": f.path, "line": f.start_line, "side": "RIGHT", "body": _comment_body(f)})
        else:
            summary_only.append(f)
    body = [COMMENT_MARKER, f"### Agentic security review ({result.mode})",
            f"Commit `{head_sha}` · run `{result.run_id}` · status {result.status}"]
    if result.illustrative:
        body.append("> Illustrative mock output — not a model result.")
    if summary_only:
        body += ["", "Findings outside the changed lines:"]
        body += [f"- `{f.path}:{f.start_line}` {f.title} ({f.status.value}, {f.severity.value})" for f in summary_only[:30]]
    if not selected:
        body += ["", "No findings selected for comments."]
    return {"payload": {"commit_id": head_sha, "event": "COMMENT", "body": "\n".join(body), "comments": comments},
            "summary_only": [f.id for f in summary_only], "published": False}


# --------------------------------------------------------------------------------------------
# SEC-013: structured PR context (head/base SHA, changed files, diff hunks)
# --------------------------------------------------------------------------------------------

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SHA = re.compile(r"^[0-9a-f]{40}$")
PYTHON_SUFFIXES = (".py", ".pyi")


@dataclass(frozen=True)
class Hunk:
    """One unified-diff hunk. `new_start`/`new_count` describe the right (head) side."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    added: tuple[int, ...] = ()  # head-side line numbers of '+' lines
    right_lines: tuple[int, ...] = ()  # head-side lines visible in the diff (added + context)

    @property
    def new_end(self) -> int:
        """Last head-side line; for a pure deletion, the line *after which* lines were removed."""
        return max(self.new_start, self.new_start + self.new_count - 1)


def parse_hunks(patch: str | None) -> list[Hunk]:
    """Parse a GitHub `patch` string (unified diff without file headers) into hunks."""
    hunks: list[Hunk] = []
    if not patch:
        return hunks
    cur: tuple[int, int, int, int] | None = None
    new_line = 0
    added: list[int] = []
    right: list[int] = []

    def close() -> None:
        if cur is not None:
            hunks.append(Hunk(*cur, added=tuple(added), right_lines=tuple(right)))

    for raw in patch.splitlines():
        m = _HUNK.match(raw)
        if m:
            close()
            cur = (int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1))
            new_line, added, right = cur[2], [], []
            continue
        if cur is None or raw.startswith("\\"):  # preamble, or "\ No newline at end of file"
            continue
        if raw.startswith("-"):
            continue
        if raw.startswith("+"):
            added.append(new_line)
            right.append(new_line)
            new_line += 1
        elif raw.startswith(" ") or raw == "":  # context ("" = context line whose space was stripped)
            right.append(new_line)
            new_line += 1
    close()
    return hunks


@dataclass
class ChangedFile:
    filename: str
    status: str  # added | modified | removed | renamed | copied | changed | unchanged
    additions: int = 0
    deletions: int = 0
    previous_filename: str | None = None
    hunks: list[Hunk] = field(default_factory=list)
    patch_available: bool = True  # GitHub omits `patch` for binary or very large diffs

    @property
    def is_python(self) -> bool:
        return self.filename.endswith(PYTHON_SUFFIXES)

    @property
    def right_lines(self) -> set[int]:
        """Head-side line numbers an inline review comment can be attached to."""
        return {ln for h in self.hunks for ln in h.right_lines}

    @property
    def added_lines(self) -> set[int]:
        return {ln for h in self.hunks for ln in h.added}


@dataclass
class PRContext:
    owner: str
    repo: str
    number: int
    head_sha: str
    base_sha: str
    head_ref: str | None = None
    base_ref: str | None = None
    head_repo: str | None = None  # "owner/repo" of the head (differs from the base repo for fork PRs)
    files: list[ChangedFile] = field(default_factory=list)
    skipped_files: list[dict] = field(default_factory=list)  # unsafe file names etc.
    truncated: bool = False  # file listing incomplete (page limit / GitHub's 3000-file cap)
    fetched_at: str = ""

    @property
    def is_fork(self) -> bool:
        return self.head_repo is not None and self.head_repo.lower() != f"{self.owner}/{self.repo}".lower()

    def changed_filenames(self) -> list[str]:
        """Files present at the head commit (removed files excluded)."""
        return [f.filename for f in self.files if f.status != "removed"]

    def python_files(self) -> list[ChangedFile]:
        return [f for f in self.files if f.is_python and f.status != "removed"]

    def diff_lines(self) -> dict[str, set[int]]:
        return {f.filename: f.right_lines for f in self.files if f.status != "removed"}

    def hunk_ranges(self) -> dict[str, list[list[int]] | None]:
        """JSON-friendly scope: path -> [[new_start, new_count], ...]; None = changed, patch unknown."""
        out: dict[str, list[list[int]] | None] = {}
        for f in self.files:
            if f.status == "removed":
                continue
            out[f.filename] = [[h.new_start, h.new_count] for h in f.hunks] if f.patch_available else None
        return out


def parse_pr_files(payload: list[dict]) -> tuple[list[ChangedFile], list[dict]]:
    """Parse the `GET pulls/<n>/files` payload. File names are untrusted (chosen by the PR author)."""
    files: list[ChangedFile] = []
    skipped: list[dict] = []
    for item in payload:
        name = item.get("filename") if isinstance(item, dict) else None
        if not isinstance(name, str):
            skipped.append({"filename": repr(name)[:200], "reason": "missing filename"})
            continue
        try:
            safe = validate_relative_path(name)
        except ValueError as exc:
            skipped.append({"filename": name[:200], "reason": f"unsafe path: {exc}"})
            continue
        patch = item.get("patch")
        prev = item.get("previous_filename")
        files.append(ChangedFile(
            filename=safe,
            status=str(item.get("status", "modified")),
            additions=int(item.get("additions") or 0),
            deletions=int(item.get("deletions") or 0),
            previous_filename=prev if isinstance(prev, str) else None,
            hunks=parse_hunks(patch) if isinstance(patch, str) else [],
            patch_available=isinstance(patch, str),
        ))
    return files, skipped


def fetch_pr_context(owner: str, repo: str, number: int, max_pages: int = 30,
                     getter: Callable[[str], object] | None = None) -> PRContext:
    """Fetch PR metadata and changed files via read-only REST. `getter` is injectable for tests."""
    getter = getter or _get
    meta = getter(f"{API}/repos/{owner}/{repo}/pulls/{int(number)}")
    head, base = meta.get("head") or {}, meta.get("base") or {}
    head_sha, base_sha = str(head.get("sha", "")), str(base.get("sha", ""))
    if not _SHA.match(head_sha) or not _SHA.match(base_sha):
        raise ValueError("PR metadata lacks a valid head/base commit SHA")
    raw_files = fetch_pr_files(owner, repo, number, max_pages=max_pages, getter=getter)
    files, skipped = parse_pr_files(raw_files)
    head_repo = head.get("repo") if isinstance(head.get("repo"), dict) else {}
    changed = meta.get("changed_files")
    truncated = len(raw_files) >= max_pages * 100 or (isinstance(changed, int) and changed > len(raw_files))
    return PRContext(
        owner=owner, repo=repo, number=int(number), head_sha=head_sha, base_sha=base_sha,
        head_ref=head.get("ref"), base_ref=base.get("ref"), head_repo=head_repo.get("full_name"),
        files=files, skipped_files=skipped, truncated=truncated,
        fetched_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
