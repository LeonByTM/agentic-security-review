"""Changed-file scope for PR reviews (SEC-013).

A `ChangedFileScope` describes which files (and which head-side line ranges) a pull request changed.
The investigation uses it through `scope_candidates`, which restricts (default) or re-orders the
candidate list so that the agent's budget is spent on the changed code first:

    tier 0  candidate lines overlap a diff hunk (± `context_lines`)
    tier 1  candidate is in a changed file, outside the hunks (surrounding context)
    tier 2  candidate is in an unchanged file but one of its `related_files` changed
    tier 3  unrelated to the PR

`restrict` keeps tiers 0-2 (changed files + context), `prioritize` keeps everything ordered by tier.
Within a tier the incoming order (the pipeline's priority order) is preserved.

The scope is plain data (no network); it can be rebuilt from a `Snapshot` or from the snapshot
dict stored in a `RunResult`, so a review preview can be built later from a saved result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Literal, Sequence, TypeVar

from .pr import PYTHON_SUFFIXES, PRContext

T = TypeVar("T")
ScopeMode = Literal["restrict", "prioritize"]

TIER_HUNK, TIER_FILE, TIER_RELATED, TIER_OUT = 0, 1, 2, 3


@dataclass
class ChangedFileScope:
    head_sha: str | None
    base_sha: str | None = None
    # path -> [(new_start, new_count), ...]; None means "file changed, hunks unknown" (no patch)
    files: dict[str, list[tuple[int, int]] | None] = field(default_factory=dict)
    context_lines: int = 3
    pr_number: int | None = None

    # ---- construction -------------------------------------------------------------------
    @classmethod
    def from_pr_context(cls, ctx: PRContext, context_lines: int = 3) -> "ChangedFileScope":
        return cls.from_hunk_ranges(ctx.hunk_ranges(), ctx.head_sha, ctx.base_sha, context_lines, ctx.number)

    @classmethod
    def from_hunk_ranges(cls, ranges: dict[str, Any] | None, head_sha: str | None, base_sha: str | None = None,
                         context_lines: int = 3, pr_number: int | None = None) -> "ChangedFileScope":
        files: dict[str, list[tuple[int, int]] | None] = {}
        for path, hunks in (ranges or {}).items():
            files[str(path)] = None if hunks is None else [(int(a), int(b)) for a, b in hunks]
        return cls(head_sha=head_sha, base_sha=base_sha, files=files, context_lines=context_lines,
                   pr_number=pr_number)

    @classmethod
    def from_snapshot(cls, snapshot: Any, context_lines: int = 3) -> "ChangedFileScope | None":
        """Scope of a PR snapshot, or None when there is no usable PR scope (full analysis)."""
        return cls.from_snapshot_dict(snapshot.public_dict() if hasattr(snapshot, "public_dict") else snapshot,
                                      context_lines)

    @classmethod
    def from_snapshot_dict(cls, snap: dict, context_lines: int = 3) -> "ChangedFileScope | None":
        if not snap or snap.get("pr_scope_status") != "ok":
            return None
        ranges = snap.get("pr_hunks")
        if ranges is None:  # older snapshots: changed files known, hunks unknown
            changed = snap.get("changed_files")
            if not changed:
                return None
            ranges = {p: None for p in changed}
        return cls.from_hunk_ranges(ranges, snap.get("head_sha") or snap.get("commit"), snap.get("base_sha"),
                                    context_lines, snap.get("pr_number"))

    # ---- queries --------------------------------------------------------------------------
    @property
    def python_files(self) -> list[str]:
        return sorted(p for p in self.files if p.endswith(PYTHON_SUFFIXES))

    def contains_file(self, path: str) -> bool:
        return path in self.files

    def diff_lines(self) -> dict[str, set[int]]:
        """Head-side lines visible in the diff (valid inline-comment anchors). Unknown hunks -> empty."""
        out: dict[str, set[int]] = {}
        for path, hunks in self.files.items():
            out[path] = set() if hunks is None else {
                ln for start, count in hunks for ln in range(start, start + count)}
        return out

    def touches_hunk(self, path: str, start: int, end: int | None = None) -> bool:
        """True if [start, end] (± context_lines) overlaps a hunk of `path` (incl. pure deletions)."""
        if path not in self.files:
            return False
        hunks = self.files[path]
        if hunks is None:  # patch unavailable: the whole file counts as changed
            return True
        end = start if end is None else max(start, end)
        lo, hi = start - self.context_lines, end + self.context_lines
        for h_start, count in hunks:
            h_end = max(h_start, h_start + count - 1)
            if h_start <= hi and h_end >= lo:
                return True
        return False

    def tier(self, path: str, start: int, end: int | None = None, related: Iterable[str] = ()) -> int:
        if self.touches_hunk(path, start, end):
            return TIER_HUNK
        if path in self.files:
            return TIER_FILE
        if any(r in self.files for r in related):
            return TIER_RELATED
        return TIER_OUT

    def to_dict(self) -> dict:
        return {"head_sha": self.head_sha, "base_sha": self.base_sha, "pr_number": self.pr_number,
                "context_lines": self.context_lines,
                "files": {p: (None if h is None else [list(x) for x in h]) for p, h in sorted(self.files.items())}}


def _tier_of(item: Any, scope: ChangedFileScope) -> int:
    path = getattr(item, "path")
    start = int(getattr(item, "start_line"))
    end = int(getattr(item, "end_line", start) or start)
    return scope.tier(path, start, end, getattr(item, "related_files", None) or ())


def scope_candidates(candidates: Sequence[T], scope: ChangedFileScope | None,
                     mode: ScopeMode = "restrict") -> tuple[list[T], list[T]]:
    """Return (in_scope, out_of_scope) for investigation candidates (or findings).

    Works on any object with `path`, `start_line`, `end_line` and optional `related_files`
    (e.g. `discovery.Candidate`, `findings.Finding`). With `scope=None` (no PR, or PR scope not
    trustworthy) the list is returned unchanged. Objects are not mutated.
    """
    items = list(candidates)
    if scope is None:
        return items, []
    tiers = [_tier_of(c, scope) for c in items]
    order = sorted(range(len(items)), key=lambda i: tiers[i])  # stable: keeps priority order per tier
    if mode == "prioritize":
        return [items[i] for i in order], []
    if mode != "restrict":
        raise ValueError(f"unknown scope mode {mode!r}")
    keep = [items[i] for i in order if tiers[i] != TIER_OUT]
    out = [items[i] for i in range(len(items)) if tiers[i] == TIER_OUT]
    return keep, out


def scope_summary(candidates: Sequence[Any], scope: ChangedFileScope | None) -> dict[str, int]:
    """Counts per tier, for coverage/reporting."""
    names = {TIER_HUNK: "in_changed_lines", TIER_FILE: "in_changed_files", TIER_RELATED: "related_changed",
             TIER_OUT: "out_of_scope"}
    counts = {v: 0 for v in names.values()}
    if scope is None:
        counts["out_of_scope"] = 0
        counts["unscoped"] = len(candidates)
        return counts
    for c in candidates:
        counts[names[_tier_of(c, scope)]] += 1
    return counts


def prioritize_paths(paths: Sequence[str], scope: ChangedFileScope | None) -> list[str]:
    """Order file paths with changed files first (e.g. for mode B's fixed context)."""
    if scope is None:
        return list(paths)
    return sorted(paths, key=lambda p: 0 if p in scope.files else 1)
