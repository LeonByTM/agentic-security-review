"""Repository intake and immutable snapshots (workflow steps 1-2).

A snapshot is a disposable, read-only copy of the eligible files of a repository
at a pinned commit (or, for a non-git folder, a pinned content hash). All three
analysis modes run against the same snapshot, identified by `snapshot_id`.

Intake never executes repository code or hooks:
  * local folders are copied file-by-file (symlinks are skipped, never followed);
  * GitHub repositories are fetched with hooks disabled, LFS smudge disabled,
    no submodules, non-interactive auth, and a timeout.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .config import Limits
from .safety import is_secret_file

COPY_SUFFIXES = {
    ".py", ".pyi", ".txt", ".toml", ".cfg", ".ini", ".yaml", ".yml", ".json",
    ".html", ".jinja", ".jinja2", ".j2", ".md", ".rst", ".sql",
}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "env", "node_modules",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "dist", "build", ".devstate",
    "site-packages", ".idea", ".vscode",
}
GITHUB_URL = re.compile(r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]{1,100})/(?P<repo>[A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
SAFE_REF = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")


class IntakeError(RuntimeError):
    pass


@dataclass
class Snapshot:
    snapshot_id: str
    root: str  # absolute path of the read-only source copy
    source_kind: str  # local | github | github_pr
    source: str  # local path or repository URL (no credentials)
    ref: str | None
    commit: str | None  # git commit SHA if known
    dirty: bool | None  # local git worktree had uncommitted changes when copied
    content_hash: str
    created_at: str
    files: list[str] = field(default_factory=list)
    python_files: list[str] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    changed_files: list[str] | None = None  # PR scope, if known
    pr_number: int | None = None
    total_bytes: int = 0
    # SEC-013 PR context. `head_sha` is the commit that was actually analyzed (for a PR: pull/<n>/head,
    # cross-checked against the REST API). `pr_hunks`: path -> [[new_start, new_count], ...] (None =
    # file changed but patch unavailable). `pr_scope_status`: ok | unavailable | head_mismatch | truncated | n/a.
    head_sha: str | None = None
    base_sha: str | None = None
    pr_hunks: dict[str, list[list[int]] | None] | None = None
    pr_scope_status: str = "n/a"
    pr_scope_detail: str = ""

    @property
    def path(self) -> Path:
        return Path(self.root)

    def public_dict(self) -> dict:
        d = asdict(self)
        d.pop("files", None)
        d["file_count"] = len(self.files)
        d["python_file_count"] = len(self.python_files)
        d["skipped_count"] = len(self.skipped)
        d["skipped"] = self.skipped[:50]
        return d

    def save(self, meta_path: Path) -> None:
        meta_path.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, meta_path: Path) -> "Snapshot":
        return cls(**json.loads(Path(meta_path).read_text()))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _git(args: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", tempfile.gettempdir()),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    # Proxy / CA settings are needed in some networks; no credentials are passed.
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
              "SSL_CERT_FILE", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE"):
        if k in os.environ:
            env[k] = os.environ[k]
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
           "-c", "core.fsmonitor=false", *args]
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)


def analysis_roots(changed_py: list[str]) -> list[str]:
    """Folders a change belongs to: the top two path levels of every changed file (the file itself at the root)."""
    roots = set()
    for f in changed_py:
        parts = Path(f).parts
        roots.add("/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) == 2 else f))
    return sorted(roots)


def _inventory_and_copy(src: Path, dest: Path, limits: Limits,
                        first: list[str] | None = None) -> tuple[list[str], list[str], list[dict], int]:
    """Copy the analysable files within the limits. `first` (a PR's changed files) is copied before anything
    else, then the rest of their project folders, so the limits can never push the change out."""
    changed = set(first or [])
    roots = tuple(f"{r}/" for r in analysis_roots(sorted(changed)))
    eligible: list[tuple[str, Path, int]] = []
    files: list[str] = []
    py_files: list[str] = []
    skipped: list[dict] = []
    total = 0
    src = src.resolve()
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        d = Path(dirpath)
        keep = []
        for name in sorted(dirnames):
            full = d / name
            rel = full.relative_to(src).as_posix()
            if name in SKIP_DIRS or name.endswith(".egg-info"):
                continue
            if full.is_symlink():
                skipped.append({"path": rel, "reason": "symlink (not followed)"})
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = d / name
            rel = full.relative_to(src).as_posix()
            if full.is_symlink():
                skipped.append({"path": rel, "reason": "symlink (not followed)"})
                continue
            if is_secret_file(rel):
                skipped.append({"path": rel, "reason": "credential-like file excluded"})
                continue
            if full.suffix.lower() not in COPY_SUFFIXES:
                continue
            try:
                size = full.lstat().st_size
            except OSError as exc:
                skipped.append({"path": rel, "reason": f"unreadable: {exc.__class__.__name__}"})
                continue
            if size > limits.max_file_bytes:
                skipped.append({"path": rel, "reason": f"file too large ({size} bytes)"})
                continue
            eligible.append((rel, full, size))
    if changed:  # stable sort: walk order is kept within each group
        eligible.sort(key=lambda e: 0 if e[0] in changed else 1 if e[0].startswith(roots) else 2)
    for rel, full, size in eligible:
        if len(files) >= limits.max_files:
            skipped.append({"path": rel, "reason": "max_files limit reached"})
            continue
        if total + size > limits.max_total_bytes:
            skipped.append({"path": rel, "reason": "max_total_bytes limit reached"})
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(full, target, follow_symlinks=False)
        files.append(rel)
        if full.suffix.lower() in (".py", ".pyi"):
            py_files.append(rel)
        total += size
    return files, py_files, skipped, total


def _content_hash(root: Path, files: list[str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode() + b"\0")
        h.update(hashlib.sha256((root / rel).read_bytes()).digest())
    return h.hexdigest()


def _make_read_only(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            p.chmod(stat.S_IRUSR | stat.S_IRGRP)
    # directories stay traversable but not writable
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        Path(dirpath).chmod(stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)


def remove_snapshot_dir(path: Path) -> None:
    """Delete a snapshot directory (restores write permission first)."""
    if not path.exists():
        return
    for dirpath, dirnames, filenames in os.walk(path):
        Path(dirpath).chmod(stat.S_IRWXU)
        for n in filenames:
            try:
                (Path(dirpath) / n).chmod(stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def _finalize(src_dir: Path, store: Path, limits: Limits, first: list[str] | None = None, **meta) -> Snapshot:
    store.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="snap-", dir=store))
    src_copy = staging / "src"
    src_copy.mkdir()
    files, py_files, skipped, total = _inventory_and_copy(src_dir, src_copy, limits, first)
    chash = _content_hash(src_copy, files)
    commit = meta.get("commit")
    ident = hashlib.sha256(f"{commit or ''}|{chash}".encode()).hexdigest()[:16]
    final = store / ident
    if final.exists():
        remove_snapshot_dir(staging)
        existing = Snapshot.load(final / "snapshot.json")
        # Same content, possibly fetched in a different context (as a PR now, or as a plain branch /
        # local run after an earlier PR run): the run-context metadata always follows the *current*
        # fetch, and PR fields not supplied now are reset, so a stale PR scope can never restrict a
        # non-PR run. The read-only source copy is untouched.
        for key in RUN_CONTEXT_KEYS:
            setattr(existing, key, meta.get(key, RUN_CONTEXT_DEFAULTS.get(key)))
        existing.save(final / "snapshot.json")
        return existing
    staging.rename(final)
    snap = Snapshot(
        snapshot_id=ident,
        root=str((final / "src").resolve()),
        content_hash=chash,
        created_at=_now(),
        files=files,
        python_files=py_files,
        skipped=skipped,
        total_bytes=total,
        **meta,
    )
    snap.save(final / "snapshot.json")
    _make_read_only(final / "src")
    return snap


def changed_but_skipped(snap: "Snapshot") -> list[dict]:
    """Files the PR changes that were left out of the snapshot (limits, size, credential-like name, symlink)."""
    changed = set(snap.changed_files or [])
    return [s for s in snap.skipped if s["path"] in changed]


PR_META_KEYS = ("source_kind", "ref", "changed_files", "pr_number", "head_sha", "base_sha", "pr_hunks",
                "pr_scope_status", "pr_scope_detail")
# Fields that describe how a snapshot was fetched (not its content); refreshed on every cache hit.
RUN_CONTEXT_KEYS = PR_META_KEYS + ("source", "commit", "dirty")
RUN_CONTEXT_DEFAULTS = {"changed_files": None, "pr_number": None, "head_sha": None, "base_sha": None,
                        "pr_hunks": None, "pr_scope_status": "n/a", "pr_scope_detail": "", "ref": None,
                        "dirty": None, "commit": None}


def pr_scope_metadata(owner: str, repo: str, pr_number: int, commit: str | None, fetch=None) -> dict:
    """PR metadata for a snapshot whose source commit is `commit` (read-only REST, never fatal).

    The changed-file scope is only marked usable (`pr_scope_status="ok"`) when the PR head reported by
    the API equals the commit that was fetched; otherwise (PR updated between the two requests) the diff
    hunks would describe a different commit, so they are recorded but not used.
    """
    if fetch is None:
        from .github.pr import fetch_pr_context as fetch  # network, read-only
    meta: dict = {"head_sha": commit, "pr_number": pr_number, "changed_files": None, "base_sha": None,
                  "pr_hunks": None, "pr_scope_status": "unavailable", "pr_scope_detail": ""}
    try:
        ctx = fetch(owner, repo, pr_number)
    except Exception as exc:  # recorded, not fatal: the analysis falls back to the full snapshot
        meta["pr_scope_detail"] = f"could not fetch PR context: {exc.__class__.__name__}: {str(exc)[:200]}"
        return meta
    meta.update(changed_files=ctx.changed_filenames(), base_sha=ctx.base_sha, pr_hunks=ctx.hunk_ranges())
    notes = []
    if ctx.skipped_files:
        notes.append(f"{len(ctx.skipped_files)} changed files with unsafe names ignored")
    if ctx.truncated:
        notes.append("changed-file list truncated by the API")
    if ctx.truncated:
        # Changed files missing from a truncated listing would be dropped as "outside the PR scope":
        # fall back to analyzing the full snapshot instead.
        meta["pr_scope_status"] = "truncated"
        notes.insert(0, "scope not used (incomplete changed-file list)")
    elif commit and ctx.head_sha != commit:
        meta["pr_scope_status"] = "head_mismatch"
        notes.insert(0, f"PR head moved: API reports {ctx.head_sha[:12]}, fetched {commit[:12]}; scope not used")
    elif not commit:
        notes.insert(0, "fetched commit unknown; scope not used")
    else:
        meta["pr_scope_status"] = "ok"
    meta["pr_scope_detail"] = "; ".join(notes)
    return meta


def snapshot_local(path: str | Path, store: Path, limits: Limits | None = None) -> Snapshot:
    """Snapshot an authorized local folder. The user's folder is only read, never modified."""
    limits = limits or Limits()
    src = Path(path).expanduser()
    if not src.is_dir():
        raise IntakeError(f"not a directory: {src}")
    if src.is_symlink():
        raise IntakeError("refusing to snapshot a symlinked root")
    commit = None
    dirty = None
    ref = None
    top = _git(["rev-parse", "--show-toplevel"], src, timeout=20)
    if top.returncode == 0:
        head = _git(["rev-parse", "HEAD"], src, timeout=20)
        if head.returncode == 0:
            commit = head.stdout.strip()
            st = _git(["status", "--porcelain", "--untracked-files=no", "--", "."], src, timeout=60)
            dirty = bool(st.stdout.strip()) if st.returncode == 0 else None
            br = _git(["rev-parse", "--abbrev-ref", "HEAD"], src, timeout=20)
            ref = br.stdout.strip() if br.returncode == 0 else None
    return _finalize(
        src, store, limits,
        source_kind="local", source=str(src.resolve()), ref=ref, commit=commit, dirty=dirty, head_sha=commit,
    )


def parse_github_url(url: str) -> tuple[str, str]:
    m = GITHUB_URL.match(url.strip())
    if not m:
        raise IntakeError("only https://github.com/<owner>/<repo> URLs are accepted")
    return m.group("owner"), m.group("repo")


def is_repo_approved(owner: str, repo: str, approved: str | None = None) -> bool:
    """APPROVED_GITHUB_REPOS: comma-separated 'owner/repo' or 'owner/*' entries."""
    approved = os.environ.get("APPROVED_GITHUB_REPOS", "") if approved is None else approved
    full = f"{owner}/{repo}".lower()
    for entry in (e.strip().lower() for e in approved.split(",")):
        if not entry:
            continue
        if entry == full or (entry.endswith("/*") and full.split("/")[0] == entry[:-2]):
            return True
    return False


def snapshot_github(
    url: str,
    store: Path,
    ref: str | None = None,
    pr_number: int | None = None,
    limits: Limits | None = None,
    approved: str | None = None,
    timeout: int = 180,
    pr_context_fetch=None,
) -> Snapshot:
    """Fetch an approved public GitHub repository at a ref or PR head into a disposable snapshot."""
    limits = limits or Limits()
    owner, repo = parse_github_url(url)
    if not is_repo_approved(owner, repo, approved):
        raise IntakeError(
            f"{owner}/{repo} is not in APPROVED_GITHUB_REPOS. Add it there only if you are "
            "authorized to analyze it."
        )
    if ref is not None and (not SAFE_REF.match(ref) or ref.startswith("-") or ".." in ref):
        raise IntakeError("invalid ref")
    if pr_number is not None and (not isinstance(pr_number, int) or pr_number <= 0):
        raise IntakeError("invalid PR number")
    clean_url = f"https://github.com/{owner}/{repo}.git"
    work = Path(tempfile.mkdtemp(prefix="fetch-"))
    try:
        for args in (["init", "-q"], ["remote", "add", "origin", clean_url]):
            r = _git(args, work, timeout=30)
            if r.returncode != 0:
                raise IntakeError(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
        target = f"pull/{pr_number}/head" if pr_number else (ref or "HEAD")
        r = _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", target], work, timeout=timeout)
        if r.returncode != 0:
            raise IntakeError(f"git fetch failed: {r.stderr.strip()[:300]}")
        r = _git(["checkout", "-q", "--detach", "FETCH_HEAD"], work, timeout=60)
        if r.returncode != 0:
            raise IntakeError(f"git checkout failed: {r.stderr.strip()[:300]}")
        commit = _git(["rev-parse", "HEAD"], work, timeout=20).stdout.strip() or None
        pr_meta: dict = {"head_sha": commit}
        if pr_number:
            pr_meta = pr_scope_metadata(owner, repo, pr_number, commit, fetch=pr_context_fetch)
            if pr_meta["pr_scope_status"] != "ok":
                print(f"[intake] PR scope {pr_meta['pr_scope_status']}: {pr_meta['pr_scope_detail']}")
        snap = _finalize(
            work, store, limits, first=pr_meta.get("changed_files"),
            source_kind="github_pr" if pr_number else "github",
            source=f"https://github.com/{owner}/{repo}",
            ref=target, commit=commit, dirty=False, **pr_meta,
        )
        for item in changed_but_skipped(snap):
            print(f"[intake] WARNING changed file not analysed: {item['path']} ({item['reason']})")
        return snap
    finally:
        shutil.rmtree(work, ignore_errors=True)
