"""Local Git checkpoints (DEV-008).

Inspects Git state and makes *local* commits of explicitly listed files after a ticket is owner-authorized,
verified and the approval permits Git commits. This module deliberately contains no code that talks to a
remote: it can only inspect, stage listed files, create/switch a local branch and commit.

Safety properties:
- never resets, stashes, cleans or force-checks-out; a dirty worktree is preserved, and a branch switch is
  only attempted when every change in the worktree belongs to the listed files;
- stages only the listed paths (``git add -- <files>``); the commit is built from a TEMPORARY index that
  holds HEAD plus exactly the staged blobs of the listed files (``read-tree``/``update-index``/``write-tree``/
  ``commit-tree``/``update-ref``), so unrelated changes - even ones already staged by someone else - stay out
  of the commit, and nothing is re-read from the working tree after the staged blobs were checked;
- with ``expected_sha256`` (the reviewed content), every staged blob is compared with it after ``git add``;
  any mismatch (a late edit by a lingering process) refuses the commit;
- refuses forbidden paths (see :func:`devtools.authorization.check_changed_paths`) and likely secrets;
- argv lists only (no shell), ``GIT_TERMINAL_PROMPT=0``; hooks, fsmonitor, signing and the global
  attributes file disabled with ``-c``; the user's and the system's git config are not read at all
  (``GIT_CONFIG_GLOBAL=/dev/null``, ``GIT_CONFIG_NOSYSTEM=1``, isolated HOME). Identity: repository-local
  ``user.name``/``user.email`` if set, else ``devtools-orchestrator <devtools@localhost>``.
- git runs with a scrubbed environment (no API keys/tokens) and ``--literal-pathspecs`` (a file named ``*``
  never stages other files); files that were dirty before the session (``preexisting_dirty``) are refused.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Mapping, Sequence

from .adapter import scrubbed_env
from .authorization import check_changed_paths

TICKET_ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-\d+$")
MAX_SUMMARY = 72
MAX_SCAN_BYTES = 1_000_000

SECRET_NAME_PATTERNS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa*", "id_dsa*",
    "id_ecdsa*", "id_ed25519*", ".netrc", ".pypirc", ".npmrc", "credentials.json", "*.kdbx",
)
SECRET_CONTENT_PATTERNS = (
    re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(rb"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{32,}"),
    re.compile(rb"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
)

# Config could otherwise make git execute programs (hooks, fsmonitor, signing, attribute filters). The global
# and system config are not read at all (GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1, HOME is an empty
# temp dir); the repository's own .git/config is owner-controlled (write-denied in every sandbox profile and
# hashed by the orchestrator) and these overrides apply on top of it.
_SAFE_CONFIG = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false",
                "-c", "core.attributesFile=/dev/null")
DEFAULT_IDENTITY = ("devtools-orchestrator", "devtools@localhost")

@dataclass
class GitState:
    is_repo: bool
    branch: str | None
    head: str | None
    dirty_files: list[str] = field(default_factory=list)
    untracked: list[str] = field(default_factory=list)


@dataclass
class CheckpointResult:
    committed: bool
    commit_hash: str | None
    reason: str
    staged: list[str] = field(default_factory=list)


_HOME: str | None = None
#: Private (0700) directory for git's isolated HOME and the temporary index, set for the duration of a
#: ``git_state``/``checkpoint`` call by its ``private_dir`` argument. The orchestrator passes a directory
#: inside its state dir, which every sandbox profile denies; $TMPDIR is writable by sandboxed processes, so
#: a surviving sandboxed daemon could otherwise swap the temporary index (round-3 B1).
_PRIVATE: contextvars.ContextVar[Path | None] = contextvars.ContextVar("devtools_git_private", default=None)


def _private_subdir(name: str) -> Path | None:
    base = _PRIVATE.get()
    if base is None:
        return None
    d = Path(base) / name
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(base, 0o700)
    os.chmod(d, 0o700)
    return d


def _isolated_home() -> str:
    """An empty private directory used as HOME/XDG_CONFIG_HOME for git (never the owner's home).

    Inside ``private_dir`` when one is set; otherwise (direct calls outside the orchestrator) a per-process
    ``mkdtemp`` directory (0700) in $TMPDIR.
    """
    private = _private_subdir("git-home")
    if private is not None:
        return str(private)
    global _HOME
    if _HOME is None or not Path(_HOME).is_dir():
        _HOME = tempfile.mkdtemp(prefix="devtools-git-home-")
    return _HOME


@contextlib.contextmanager
def _using_private_dir(private_dir: Path | str | None):
    token = _PRIVATE.set(Path(private_dir) if private_dir is not None else _PRIVATE.get())
    try:
        yield
    finally:
        _PRIVATE.reset(token)


def _env(extra: dict | None = None) -> dict:
    """Isolated environment: no API keys/tokens, no user/system git config, no inherited ``GIT_*``.

    ``scrubbed_env`` copies only an allow-list (``HOME`` among it), so ``GIT_CONFIG_*``, ``GIT_DIR``,
    ``GIT_INDEX_FILE``, ``XDG_CONFIG_HOME`` etc. from the caller never reach git; HOME is replaced.
    """
    env = scrubbed_env()
    home = _isolated_home()
    env.update(HOME=home, XDG_CONFIG_HOME=home, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_EDITOR="true", GIT_PAGER="cat",
               GIT_ASKPASS="", SSH_ASKPASS="", LC_ALL="C")
    env.update(extra or {})
    return env


def _git(repo: Path, *args: str, check: bool = False, env: dict | None = None,
         input: bytes | None = None) -> subprocess.CompletedProcess:
    # --literal-pathspecs: a file literally named "*" or ":(glob)x" must never match other files
    proc = subprocess.run(["git", "--literal-pathspecs", *_SAFE_CONFIG, *args], cwd=str(repo), env=_env(env),
                          capture_output=True, timeout=60, input=input)
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, proc.args, proc.stdout, proc.stderr)
    return proc


def identity_env(repo: Path) -> dict:
    """Author/committer: the repository-local ``user.name``/``user.email`` if set, else DEFAULT_IDENTITY."""
    name = _out(_git(repo, "config", "--local", "--get", "user.name")) or DEFAULT_IDENTITY[0]
    email = _out(_git(repo, "config", "--local", "--get", "user.email")) or DEFAULT_IDENTITY[1]
    return {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name,
            "GIT_COMMITTER_EMAIL": email}


def _out(proc: subprocess.CompletedProcess) -> str:
    return proc.stdout.decode("utf-8", "surrogateescape").strip()


def _err(proc: subprocess.CompletedProcess) -> str:
    lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
    return lines[-1] if lines else f"exit {proc.returncode}"


def _parse_status(raw: bytes) -> tuple[list[str], list[str]]:
    entries = raw.decode("utf-8", "surrogateescape").split("\0")
    dirty, untracked = [], []
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if len(entry) < 4:
            continue
        xy, path = entry[:2], entry[3:]
        if xy == "??":
            untracked.append(path)
        elif xy == "!!":
            continue
        else:
            dirty.append(path)
            if "R" in xy or "C" in xy:  # next NUL field is the original path
                if i < len(entries) and entries[i]:
                    dirty.append(entries[i])
                i += 1
    return dirty, untracked


def git_state(repo: Path, *, private_dir: Path | str | None = None) -> GitState:
    """Inspect ``repo`` without modifying it. ``is_repo`` is True only if ``repo`` is a work-tree root.

    ``private_dir``: see ``_PRIVATE`` (git's isolated HOME lives there).
    """
    with _using_private_dir(private_dir):
        return _git_state(Path(repo))


def _git_state(repo: Path) -> GitState:
    if not repo.is_dir():
        return GitState(False, None, None, [], [])
    top = _git(repo, "rev-parse", "--show-toplevel")
    if top.returncode != 0 or Path(_out(top)).resolve() != repo.resolve():
        return GitState(False, None, None, [], [])
    branch_p = _git(repo, "symbolic-ref", "--short", "-q", "HEAD")
    head_p = _git(repo, "rev-parse", "-q", "--verify", "HEAD")
    status = _git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if status.returncode != 0:
        return GitState(False, None, None, [], [])
    dirty, untracked = _parse_status(status.stdout)
    branch = (_out(branch_p) or None) if branch_p.returncode == 0 else None
    head = (_out(head_p) or None) if head_p.returncode == 0 else None
    return GitState(True, branch, head, dirty, untracked)


def secret_reason(repo: Path, path: str) -> str | None:
    """Why ``path`` looks like a secret (by name or content), or ``None``."""
    name = PurePosixPath(path).name.lower()  # case-insensitive: ".ENV", "X.PEM" (APFS/NTFS)
    if any(fnmatchcase(name, pat) for pat in SECRET_NAME_PATTERNS):
        return "file name matches a secret pattern"
    full = Path(repo) / path
    if full.is_file() and not full.is_symlink():
        try:
            with open(full, "rb") as fh:
                data = fh.read(MAX_SCAN_BYTES)
        except OSError:
            return "file could not be read for secret scanning"
        if any(p.search(data) for p in SECRET_CONTENT_PATTERNS):
            return "content matches a secret pattern"
    return None


def sanitize_summary(summary: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", summary or "")
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > MAX_SUMMARY:
        text = text[:MAX_SUMMARY - 3].rstrip() + "..."
    return text


def _refuse(reason: str, staged: list[str] | None = None) -> CheckpointResult:
    return CheckpointResult(False, None, reason, staged or [])


def checkpoint(repo: Path, ticket_id: str, summary: str, files: list[str], allowed_paths: list[str], *,
               authorized: bool, verified: bool, branch: str = "devtools/autonomous",
               git_commit_permitted: bool = False, preexisting_dirty: Sequence[str] = (),
               expected_sha256: Mapping[str, str | None] | None = None,
               private_dir: Path | str | None = None) -> CheckpointResult:
    """Commit exactly ``files`` on ``branch`` as ``[TICKET-ID] summary``; refuse (never force) otherwise.

    ``expected_sha256`` maps each listed file to the sha256 of the content that was reviewed (``"link:<sha>"``
    for a symlink target, ``None`` for a deletion). When given, a file whose staged blob differs is refused.
    ``private_dir`` holds git's isolated HOME and the temporary index (see ``_PRIVATE``); the orchestrator
    always passes one inside its sandbox-denied state dir.
    """
    with _using_private_dir(private_dir):
        return _checkpoint(Path(repo), ticket_id, summary, files, allowed_paths, authorized=authorized,
                           verified=verified, branch=branch, git_commit_permitted=git_commit_permitted,
                           preexisting_dirty=preexisting_dirty, expected_sha256=expected_sha256)


def _checkpoint(repo: Path, ticket_id: str, summary: str, files: list[str], allowed_paths: list[str], *,
                authorized: bool, verified: bool, branch: str, git_commit_permitted: bool,
                preexisting_dirty: Sequence[str], expected_sha256: Mapping[str, str | None] | None
                ) -> CheckpointResult:
    if not authorized:
        return _refuse("ticket is not owner-authorized")
    if not verified:
        return _refuse("ticket verification has not passed")
    if not git_commit_permitted:
        return _refuse("the owner approval does not permit Git commits")
    if not isinstance(ticket_id, str) or not TICKET_ID_RE.match(ticket_id):
        return _refuse(f"invalid ticket id {ticket_id!r}")
    message_summary = sanitize_summary(summary)
    if not message_summary:
        return _refuse("empty commit summary")
    repo = Path(repo)
    state = _git_state(repo)
    if not state.is_repo:
        return _refuse(f"{repo} is not the root of a Git work tree")
    files = list(dict.fromkeys(f[2:] if f.startswith("./") else f for f in files or []))
    if not files:
        return _refuse("no files listed to commit")
    pre = sorted(set(files) & {f[2:] if f.startswith("./") else f for f in preexisting_dirty})
    if pre:
        return _refuse(f"files had uncommitted changes before the session (owner work is never committed): {pre}")
    violations = check_changed_paths(allowed_paths, files, root=repo)
    if violations:
        return _refuse("path policy violation: " + "; ".join(violations))
    secrets_found = [f"{f}: {why}" for f in files if (why := secret_reason(repo, f))]
    if secrets_found:
        return _refuse("possible secret: " + "; ".join(secrets_found))
    changed = set(state.dirty_files) | set(state.untracked)
    unchanged = [f for f in files if f not in changed]
    if unchanged:
        return _refuse(f"listed files have no changes: {unchanged}")
    if branch.startswith("-") or _git(repo, "check-ref-format", "--branch", branch).returncode != 0:
        return _refuse(f"invalid branch name {branch!r}")

    if state.branch != branch:
        others = sorted(changed - set(files))
        if others:
            return _refuse(f"on branch {state.branch!r}, not {branch!r}, and the worktree has changes outside "
                           f"the listed files {others}; not switching branches (worktree left untouched)")
        exists = _git(repo, "rev-parse", "-q", "--verify", f"refs/heads/{branch}").returncode == 0
        sw = _git(repo, "switch", branch) if exists else _git(repo, "switch", "-c", branch)
        if sw.returncode != 0:
            return _refuse(f"could not switch to {branch!r} without discarding changes: {_err(sw)}")

    if expected_sha256 is not None:
        missing = [f for f in files if f not in expected_sha256]
        if missing:
            return _refuse(f"no reviewed content recorded for {missing}")

    add = _git(repo, "add", "--", *files)
    if add.returncode != 0:
        return _refuse(f"git add failed: {_err(add)}")
    staged = _staged_entries(repo, files)
    if staged is None:
        return _refuse("could not read the staged entries (listed files remain staged)", files)
    if expected_sha256 is not None:
        mismatched = [f for f in files if _blob_sha256(repo, staged.get(f)) != expected_sha256[f]]
        if mismatched:
            return _refuse("staged content differs from the reviewed content (changed after review; listed "
                           f"files remain staged, nothing committed): {mismatched}", files)
    message = f"[{ticket_id}] {message_summary}"
    return _commit_entries(repo, branch, message, staged, files)


def _staged_entries(repo: Path, files: list[str]) -> dict[str, tuple[str, str]] | None:
    """{path: (mode, object id)} of the listed files in the index (a staged deletion is simply absent)."""
    ls = _git(repo, "ls-files", "-s", "-z", "--", *files)
    if ls.returncode != 0:
        return None
    entries: dict[str, tuple[str, str]] = {}
    for item in ls.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if not item:
            continue
        meta, _, path = item.partition("\t")
        mode, oid, stage = meta.split()
        if stage != "0":
            return None  # unmerged entries: refuse
        entries[path] = (mode, oid)
    return entries


def _blob_sha256(repo: Path, entry: tuple[str, str] | None) -> str | None:
    if entry is None:
        return None
    mode, oid = entry
    blob = _git(repo, "cat-file", "blob", oid)
    if blob.returncode != 0:
        return "unreadable"
    digest = hashlib.sha256(blob.stdout).hexdigest()
    return "link:" + digest if mode == "120000" else digest


def _parse_diff_tree(raw: bytes) -> dict[str, tuple[str, str, str]] | None:
    """``git diff-tree -r -z`` output -> {path: (status, new mode, new oid)}; None if unparsable."""
    items = raw.decode("utf-8", "surrogateescape").split("\0")
    out: dict[str, tuple[str, str, str]] = {}
    i = 0
    while i < len(items) and items[i]:
        meta = items[i]
        if not meta.startswith(":") or i + 1 >= len(items):
            return None
        fields = meta[1:].split()
        if len(fields) != 5:
            return None
        _old_mode, new_mode, _old_oid, new_oid, status = fields
        out[items[i + 1]] = (status, new_mode, new_oid)
        i += 2
    return out


def _commit_entries(repo: Path, branch: str, message: str, staged: dict[str, tuple[str, str]],
                    files: list[str]) -> CheckpointResult:
    """Commit HEAD + the given index entries via a temporary index (no working-tree reads, no hooks).

    The temporary index lives in the private dir when one is set. Before committing, ``git diff-tree``
    between the parent and the written tree must list exactly ``files``, each with the expected blob id
    (or as deleted); after ``update-ref``, ``HEAD^{tree}`` must equal the checked tree.
    """
    head = _git(repo, "rev-parse", "-q", "--verify", "HEAD")
    parent = _out(head) if head.returncode == 0 else None
    base = _private_subdir("index")
    with tempfile.TemporaryDirectory(prefix="devtools-index-", dir=str(base) if base else None) as tmp:
        os.chmod(tmp, 0o700)
        idx = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        if parent:
            rt = _git(repo, "read-tree", parent, env=idx)
            if rt.returncode != 0:
                return _refuse(f"git read-tree failed (listed files remain staged): {_err(rt)}", files)
        zero = "0" * len(parent or "0" * 40)
        lines = []
        for f in files:
            mode, oid = staged.get(f, ("0", zero))  # mode 0 removes the entry (staged deletion)
            lines.append(f"{mode} {oid}\t{f}")
        ui = _git(repo, "update-index", "-z", "--index-info", env=idx,
                  input="\0".join(lines).encode("utf-8", "surrogateescape") + b"\0")
        if ui.returncode != 0:
            return _refuse(f"git update-index failed (listed files remain staged): {_err(ui)}", files)
        tree = _git(repo, "write-tree", env=idx)
        if tree.returncode != 0:
            return _refuse(f"git write-tree failed (listed files remain staged): {_err(tree)}", files)
    tree_id = _out(tree)
    base_tree = parent
    if base_tree is None:
        empty = _git(repo, "hash-object", "-t", "tree", "--stdin", input=b"")
        if empty.returncode != 0:
            return _refuse(f"could not compute the empty tree: {_err(empty)}", files)
        base_tree = _out(empty)
    dt = _git(repo, "diff-tree", "-r", "-z", "--no-renames", base_tree, tree_id)
    diff = _parse_diff_tree(dt.stdout) if dt.returncode == 0 else None
    problems: list[str] = []
    if diff is None:
        problems.append("git diff-tree failed or was unparsable")
    else:
        extra = sorted(set(diff) - set(files))
        if extra:
            problems.append(f"tree changes unlisted paths {extra[:10]}")
        for f in files:
            got = diff.get(f)
            want = staged.get(f)
            if got is None:
                problems.append(f"{f}: not changed in the tree")
            elif want is None and got[0] != "D":
                problems.append(f"{f}: expected a deletion, got {got[0]}")
            elif want is not None and (got[0] == "D" or (got[1], got[2]) != want):
                problems.append(f"{f}: tree entry {got[1]} {got[2][:12]} differs from the checked blob "
                                f"{want[0]} {want[1][:12]}")
    if problems:
        return _refuse("checked tree does not match the reviewed entries (nothing committed; listed files remain "
                       "staged): " + "; ".join(problems[:10]), files)
    ident = identity_env(repo)
    args = ["commit-tree", tree_id, "-m", message] + (["-p", parent] if parent else [])
    commit = _git(repo, *args, env=ident)
    if commit.returncode != 0:
        return _refuse(f"git commit failed (listed files remain staged): {_err(commit)}", files)
    new = _out(commit)
    upd = _git(repo, "update-ref", "-m", f"devtools checkpoint: {message}", "HEAD", new,
               *([parent] if parent else []))
    if upd.returncode != 0:
        return _refuse(f"git update-ref failed (listed files remain staged): {_err(upd)}", files)
    head_tree = _git(repo, "rev-parse", "--verify", "-q", "HEAD^{tree}")
    if head_tree.returncode != 0 or _out(head_tree) != tree_id:
        return CheckpointResult(False, new, f"HEAD's tree {_out(head_tree)[:12] or '?'} differs from the checked "
                                f"tree {tree_id[:12]} after update-ref (concurrent change?); inspect commit "
                                f"{new[:12]} and HEAD manually", files)
    return CheckpointResult(True, new, f"committed on {branch}: {message}", files)
