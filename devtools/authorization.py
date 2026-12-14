"""Protected owner authorization (DEV-003).

Owner approvals are bound to a *revision hash* of the scope-defining ticket fields, can expire or be revoked,
carry scoped permissions (paths, network, model, paid budget, Git commits) and are stored **outside** the
agent-writable checkout, by default in ``~/.config/agentic-security-devtools/approvals.json``.

The store file is JSON with a ``schema_version`` and an HMAC-SHA256 tag over its content. The HMAC key lives
in a ``0600`` file next to the store and is created on the first owner approval. Any mismatch makes every
check fail with ``"approval store integrity check failed"`` (fail closed).

Honest limits: without OS-level isolation a process running as the same user can read the key and forge
a valid store, or call :meth:`ApprovalStore.approve` directly. Two layers narrow this for agent-controlled
code: (1) the verification runner (:func:`devtools.review.run_verification`) executes agent-authored tests
under a macOS ``sandbox-exec`` profile that denies reads *and* writes of the approval-store directory (see
:func:`verification_policy`); (2) the Claude Code session itself runs with ``--restricted`` (file tools
confined to the working directory) plus best-effort deny rules (:mod:`devtools.adapter`), and when started
by the orchestrator it is wrapped in the same kind of ``sandbox-exec`` profile (network allowed for the
API). Same-uid processes outside these layers (the owner's own shells, other tools) are not stopped. The HMAC detects accidental or naive
modification of the store; it is not a hard guarantee. Owner-only CLI actions additionally require an interactive TTY
confirmation (:func:`require_owner_confirmation`), which non-interactive agents cannot provide, but that too
is a speed bump against a same-user process (it could allocate a pseudo-terminal), not a security boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable

from .tickets import TICKETS_DIR

REPO_ROOT = Path(__file__).resolve().parent.parent
APPROVAL_STORE_ENV = "DEVTOOLS_APPROVAL_STORE"
DEFAULT_STORE = Path("~/.config/agentic-security-devtools/approvals.json")
STORE_SCHEMA_VERSION = "1.0"
INTEGRITY_FAILED = "approval store integrity check failed"

# Only these fields define the approved scope. Status, verification, evidence, notes, timestamps,
# attempt counts, reviewer results and the authorization block itself are deliberately excluded, so that
# recording evidence does not invalidate an approval while editing the scope does. priority, retry_limit,
# relevant_files, estimated_complexity and chapter are scope too (scheduling, retry budget, context and
# chapter coverage), so changing them requires re-approval.
REVISION_FIELDS = (
    "id", "title", "description", "scope", "dependencies", "implementation_requirements", "subtasks",
    "acceptance_criteria", "required_tests", "allowed_paths", "security_considerations",
    "priority", "retry_limit", "relevant_files", "estimated_complexity", "chapter",
)

# Paths an agent may never change, whatever a ticket's allowed_paths say. Matching is case-insensitive
# (APFS and NTFS are case-insensitive by default, so ".ENV" or "Project/Tickets/" name the same files).
FORBIDDEN_PREFIXES = ("project/tickets/",)
FORBIDDEN_PARTS = (".git",)
FORBIDDEN_NAME_PATTERNS = (".env", ".env.*", "*.env", "*.pem", "*.key")

ACCEPTABLE_STATUSES = ("review", "completed")


class AuthorizationError(Exception):
    """Raised when an authorization action is refused or the approval store cannot be trusted."""


# --------------------------------------------------------------------------------------------- helpers
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return _aware(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s: str) -> datetime:
    return _aware(datetime.fromisoformat(s.replace("Z", "+00:00")))


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _inside_repo(path: Path) -> bool:
    resolved = path.expanduser().resolve()
    return resolved == REPO_ROOT or REPO_ROOT in resolved.parents


def _atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    """Write ``data`` to a temp file in the same directory, fsync, then ``os.replace`` it into place.

    If anything fails before the replace, the previous file is untouched and the temp file is removed.
    """
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def default_store_path() -> Path:
    """Approval store location: ``$DEVTOOLS_APPROVAL_STORE`` if set, else ``~/.config/...``.

    Raises :class:`AuthorizationError` if the resolved path lies inside the repository checkout.
    """
    env = os.environ.get(APPROVAL_STORE_ENV)
    path = Path(env).expanduser() if env else DEFAULT_STORE.expanduser()
    if _inside_repo(path):
        raise AuthorizationError(f"approval store must be outside the repository checkout ({REPO_ROOT}); "
                                 f"refusing {path}")
    return path


def approval_store_dir() -> Path | None:
    """Resolved directory holding the approval store and its key, or ``None`` if it cannot be resolved."""
    try:
        path = default_store_path()
    except AuthorizationError:
        env = os.environ.get(APPROVAL_STORE_ENV)
        path = (Path(env) if env else DEFAULT_STORE).expanduser()
    try:
        return Path(os.path.realpath(path.parent))
    except (OSError, ValueError):
        return None


def verification_policy(permissions: "Permissions | None", repo_root: Path, state_root: Path | None) -> dict:
    """Sandbox policy for :func:`devtools.review.run_verification` derived from an approval's permissions.

    Returns ``{"deny_write": [...], "deny_read": [...], "allow_network": bool, "allow_loopback": bool}``:

    * ``deny_write`` - the approval-store directory, ``state_root`` (orchestrator state), ``<repo>/project/
      tickets`` and ``<repo>/.git``;
    * ``deny_read`` - the approval-store directory and ``state_root`` (it may hold snapshots of files);
    * ``allow_network`` - ``permissions.network`` (False without permissions);
    * ``allow_loopback`` - ``permissions.loopback`` (False without permissions).

    The orchestrator merges it into a :class:`devtools.sandbox.SandboxPolicy` (plus the ticket dir, ``.env``
    and home-secret read denials) and passes the resulting profile to ``run_verification``.
    """
    repo = Path(os.path.realpath(Path(repo_root)))
    deny_write: list[str] = []
    deny_read: list[str] = []
    store_dir = approval_store_dir()
    if store_dir is not None:
        deny_write.append(str(store_dir))
        deny_read.append(str(store_dir))
    if state_root is not None:
        sr = str(Path(os.path.realpath(Path(state_root))))
        deny_write.append(sr)
        deny_read.append(sr)
    deny_write += [str(repo / "project" / "tickets"), str(repo / ".git")]
    return {"deny_write": list(dict.fromkeys(deny_write)), "deny_read": list(dict.fromkeys(deny_read)),
            "allow_network": bool(permissions.network) if permissions is not None else False,
            "allow_loopback": bool(getattr(permissions, "loopback", False)) if permissions is not None else False}


def revision_hash(ticket: dict) -> str:
    """SHA-256 over canonical JSON of the scope-defining fields only (see ``REVISION_FIELDS``)."""
    return hashlib.sha256(_canonical({k: ticket.get(k) for k in REVISION_FIELDS})).hexdigest()


# ----------------------------------------------------------------------------------------- data types
@dataclass
class Permissions:
    """Scoped permissions attached to an owner approval.

    * ``allowed_paths`` - repo-relative files / directory prefixes the agent may change; enforced after the
      session by :func:`check_changed_paths` (re-checked after verification and after review).
    * ``network`` - whether *verification commands* may use the network. Enforced by the verification
      sandbox (:func:`verification_policy` -> ``allow_network``; ``(deny network*)`` in the macOS
      ``sandbox-exec`` profile). Where no sandbox is available it is recorded but not enforced. The Claude
      Code session never gets network tools regardless of this flag: ``WebFetch``/``WebSearch`` (and
      ``Bash``) are always denied by the adapter.
    * ``loopback`` - whether verification commands may open TCP/UDP connections to/from ``localhost``
      (local test servers) while the network is otherwise denied. Off by default: tickets whose tests start
      a local server need the owner to grant it (``devtools authorize <ID> --loopback``). Part of the
      approved permissions (stored, HMAC-protected, shown in the confirmation prompt).
    * ``model`` - model the owner approved for the session.
    * ``paid_budget_usd`` - paid budget; 0 means no paid usage.
    * ``git_commit`` - whether local checkpoints (DEV-008) may be made.
    """

    allowed_paths: list[str] = field(default_factory=list)
    network: bool = False
    model: str | None = None
    paid_budget_usd: float = 0.0
    git_commit: bool = False
    loopback: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Permissions":
        paths = d.get("allowed_paths") or []
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise AuthorizationError("permissions.allowed_paths must be a list of strings")
        model = d.get("model")
        return cls(allowed_paths=list(paths), network=bool(d.get("network", False)),
                   model=str(model) if model is not None else None,
                   paid_budget_usd=float(d.get("paid_budget_usd", 0.0)), git_commit=bool(d.get("git_commit", False)),
                   loopback=d.get("loopback") is True)


@dataclass
class AuthDecision:
    ok: bool
    reason: str
    permissions: Permissions | None = None


def _deny(reason: str) -> AuthDecision:
    return AuthDecision(False, reason, None)


# ---------------------------------------------------------------------------------------------- store
class ApprovalStore:
    """HMAC-tagged JSON approval store kept outside the checkout. Reloaded from disk on every call."""

    def __init__(self, path: Path | str | None = None):
        p = Path(path).expanduser() if path is not None else default_store_path()
        if _inside_repo(p):
            raise AuthorizationError(f"approval store must be outside the repository checkout; refusing {p}")
        self.path = p
        self.key_path = p.with_name(p.name + ".key")

    # ---- persistence
    @staticmethod
    def _empty() -> dict:
        return {"approvals": {}, "chapters": {}, "acceptances": {}}

    def _read_key(self) -> bytes | None:
        try:
            return self.key_path.read_bytes().strip()
        except FileNotFoundError:
            return None

    def _ensure_key(self) -> bytes:
        key = self._read_key()
        if key:
            return key
        key = secrets.token_hex(32).encode()
        try:
            fd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise AuthorizationError(f"{INTEGRITY_FAILED}: key file {self.key_path} is empty") from None
        with os.fdopen(fd, "wb") as fh:
            fh.write(key + b"\n")
        return key

    @staticmethod
    def _tag(key: bytes, content: dict) -> str:
        return hmac.new(key, _canonical(content), hashlib.sha256).hexdigest()

    def load(self) -> dict:
        """Return the verified store content. Raises :class:`AuthorizationError` on any integrity problem."""
        if not self.path.exists():
            return self._empty()
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            content, tag = doc["content"], doc["hmac"]
            version = doc["schema_version"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise AuthorizationError(f"{INTEGRITY_FAILED}: unreadable store ({type(exc).__name__})") from None
        if version != STORE_SCHEMA_VERSION:
            raise AuthorizationError(f"{INTEGRITY_FAILED}: unsupported schema_version {version!r}")
        key = self._read_key()
        if not key or not isinstance(tag, str) or not hmac.compare_digest(self._tag(key, content), tag):
            raise AuthorizationError(INTEGRITY_FAILED)
        if not isinstance(content, dict):
            raise AuthorizationError(INTEGRITY_FAILED)
        for section in ("approvals", "chapters", "acceptances"):
            content.setdefault(section, {})
        return content

    def save(self, content: dict) -> None:
        """Atomically write ``content`` (tmp file + fsync + ``os.replace``), mode 0600, with an HMAC tag."""
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = self._ensure_key()
        doc = {"schema_version": STORE_SCHEMA_VERSION, "content": content, "hmac": self._tag(key, content)}
        _atomic_write(self.path, json.dumps(doc, indent=2, sort_keys=True) + "\n", 0o600)

    # ---- owner actions (the store API itself is not protected; see module docstring)
    @staticmethod
    def _record(*, approved_by: str, expires_at: datetime | None, now: datetime | None) -> dict:
        if not approved_by or not approved_by.strip():
            raise AuthorizationError("approved_by is required")
        now = _aware(now or _utcnow())
        if expires_at is not None and _aware(expires_at) <= now:
            raise AuthorizationError("expires_at must be in the future")
        return {"approved_by": approved_by.strip(), "approved_at": _iso(now),
                "expires_at": _iso(expires_at) if expires_at else None,
                "revoked": False, "revoked_at": None, "revoke_reason": None}

    def approve(self, ticket: dict, *, approved_by: str, expires_at: datetime | None = None,
                permissions: Permissions | None = None, now: datetime | None = None) -> dict:
        """Record an owner approval bound to the ticket's current revision hash."""
        tid = ticket.get("id")
        if not tid:
            raise AuthorizationError("ticket has no id")
        perms = permissions or Permissions(allowed_paths=list(ticket.get("allowed_paths") or []))
        content = self.load()
        rec = self._record(approved_by=approved_by, expires_at=expires_at, now=now)
        rec.update(ticket_id=tid, revision_hash=revision_hash(ticket), permissions=perms.to_dict())
        content["approvals"][tid] = rec
        self.save(content)
        return rec

    def approve_chapter(self, chapter_id: str, tickets: list[dict], *, approved_by: str,
                        expires_at: datetime | None = None, permissions: Permissions | None = None,
                        now: datetime | None = None) -> dict:
        """Approve a chapter, freezing its membership (ticket ids + revision hashes) at this moment.

        Tickets added to the chapter later are not covered. Without ``permissions`` each member gets its own
        ``allowed_paths`` and everything else off; with ``permissions`` the same permissions apply to all.
        """
        if not chapter_id:
            raise AuthorizationError("chapter id is required")
        if not tickets:
            raise AuthorizationError(f"chapter {chapter_id} has no tickets to approve")
        content = self.load()
        rec = self._record(approved_by=approved_by, expires_at=expires_at, now=now)
        members = {}
        for t in tickets:
            if t.get("chapter") not in (None, chapter_id):
                raise AuthorizationError(f"{t.get('id')} belongs to chapter {t.get('chapter')}, not {chapter_id}")
            perms = permissions or Permissions(allowed_paths=list(t.get("allowed_paths") or []))
            members[t["id"]] = {"revision_hash": revision_hash(t), "permissions": perms.to_dict()}
        rec.update(chapter_id=chapter_id, members=members)
        content["chapters"][chapter_id] = rec
        self.save(content)
        return rec

    def revoke(self, ticket_id: str, *, reason: str = "", now: datetime | None = None) -> dict:
        """Revoke a ticket. Works even if the ticket was only covered by a chapter approval."""
        content = self.load()
        now = _aware(now or _utcnow())
        rec = content["approvals"].get(ticket_id) or {"ticket_id": ticket_id, "revision_hash": None,
                                                      "approved_by": None, "approved_at": None,
                                                      "expires_at": None, "permissions": None}
        rec.update(revoked=True, revoked_at=_iso(now), revoke_reason=reason or None)
        content["approvals"][ticket_id] = rec
        self.save(content)
        return rec

    def revoke_chapter(self, chapter_id: str, *, reason: str = "", now: datetime | None = None) -> dict:
        content = self.load()
        rec = content["chapters"].get(chapter_id)
        if rec is None:
            raise AuthorizationError(f"chapter {chapter_id} has no approval to revoke")
        rec.update(revoked=True, revoked_at=_iso(now or _utcnow()), revoke_reason=reason or None)
        self.save(content)
        return rec

    def record_acceptance(self, ticket: dict, *, accepted_by: str, now: datetime | None = None) -> dict:
        content = self.load()
        rec = {"ticket_id": ticket["id"], "revision_hash": revision_hash(ticket), "accepted_by": accepted_by,
               "accepted_at": _iso(now or _utcnow())}
        content["acceptances"][ticket["id"]] = rec
        self.save(content)
        return rec

    # ---- checks
    @staticmethod
    def _validity(rec: dict, label: str, now: datetime) -> str | None:
        if rec.get("revoked"):
            why = f" ({rec['revoke_reason']})" if rec.get("revoke_reason") else ""
            return f"approval for {label} was revoked{why}"
        if rec.get("expires_at") and _parse_iso(rec["expires_at"]) <= now:
            return f"approval for {label} expired at {rec['expires_at']}"
        return None

    def check(self, ticket: dict, now: datetime | None = None) -> AuthDecision:
        """Decide whether ``ticket`` (in its current revision) is owner-approved right now."""
        try:
            content = self.load()
        except AuthorizationError:
            return _deny(INTEGRITY_FAILED)
        now = _aware(now or _utcnow())
        tid = ticket.get("id")
        current = revision_hash(ticket)
        direct = content["approvals"].get(tid)
        if direct is not None:
            problem = self._validity(direct, tid, now)
            if problem:
                return _deny(problem)
            if direct.get("revision_hash") != current:
                return _deny(f"{tid} was modified after approval (revision hash mismatch); re-approval required")
            return AuthDecision(True, f"{tid} approved by {direct['approved_by']} at {direct['approved_at']}"
                                      f" (expires {direct['expires_at'] or 'never'})",
                                Permissions.from_dict(direct["permissions"]))
        chap_id = ticket.get("chapter")
        chap = content["chapters"].get(chap_id) if chap_id else None
        if chap is not None:
            problem = self._validity(chap, f"chapter {chap_id}", now)
            if problem:
                return _deny(problem)
            member = chap["members"].get(tid)
            if member is None:
                return _deny(f"chapter membership changed: {tid} was not in chapter {chap_id} when it was approved "
                             "(membership is frozen); approve the ticket separately")
            if member["revision_hash"] != current:
                return _deny(f"{tid} was modified after chapter {chap_id} approval (revision hash mismatch)")
            return AuthDecision(True, f"{tid} approved via chapter {chap_id} by {chap['approved_by']}"
                                      f" at {chap['approved_at']} (expires {chap['expires_at'] or 'never'})",
                                Permissions.from_dict(member["permissions"]))
        for cid, c in content["chapters"].items():
            if tid in c.get("members", {}):
                return _deny(f"chapter membership changed: {tid} was approved in chapter {cid} "
                             f"but is now in chapter {chap_id}")
        return _deny(f"no owner approval for {tid}")

    def check_chapter(self, chapter_id: str, tickets: list[dict], now: datetime | None = None) -> AuthDecision:
        """Check a whole chapter: the current member set must equal the frozen set and every member must pass."""
        try:
            content = self.load()
        except AuthorizationError:
            return _deny(INTEGRITY_FAILED)
        chap = content["chapters"].get(chapter_id)
        if chap is None:
            return _deny(f"no owner approval for chapter {chapter_id}")
        current = {t["id"] for t in tickets if t.get("chapter") == chapter_id}
        frozen = set(chap["members"])
        if current != frozen:
            return _deny(f"chapter membership changed: added {sorted(current - frozen)}, "
                         f"removed {sorted(frozen - current)}")
        for t in tickets:
            if t.get("chapter") == chapter_id:
                d = self.check(t, now=now)
                if not d.ok:
                    return d
        return AuthDecision(True, f"chapter {chapter_id} approved ({len(frozen)} tickets)")


# ------------------------------------------------------------------------------------- owner confirmation
def require_owner_confirmation(expected: str, *, input_fn: Callable[[str], str] = input,
                               isatty: Callable[[], bool] | None = None, prompt: str | None = None) -> None:
    """Require an interactive owner to type ``expected``. Raises :class:`AuthorizationError` otherwise.

    Non-interactive callers (agents, CI, pipes) have no TTY on stdin and are refused before any prompt.
    """
    if isatty is None:
        def isatty() -> bool:
            try:
                return bool(sys.stdin and sys.stdin.isatty())
            except (AttributeError, ValueError, OSError):
                return False
    if not isatty():
        raise AuthorizationError("owner confirmation requires an interactive terminal (stdin is not a TTY); "
                                 "agents and scripts cannot perform owner-only actions")
    try:
        typed = input_fn(prompt or f"Type {expected} to confirm: ")
    except (EOFError, KeyboardInterrupt):
        raise AuthorizationError("owner confirmation aborted") from None
    if not expected or (typed or "").strip() != expected:
        raise AuthorizationError("owner confirmation text did not match; nothing was changed")


def _find(ticket_id: str, tickets: list[dict]) -> dict:
    tid = ticket_id.strip().upper()
    for t in tickets:
        if t.get("id") == tid:
            return t
    raise AuthorizationError(f"unknown ticket {ticket_id}")


def _describe(p: Permissions) -> str:
    return (f"paths={p.allowed_paths} network={p.network} model={p.model} "
            f"paid_budget_usd={p.paid_budget_usd} git_commit={p.git_commit} loopback={p.loopback}")


def cli_authorize(ticket_id: str, *, tickets: list[dict], store: ApprovalStore | None = None, days: int = 7,
                  permissions: Permissions | None = None, input_fn: Callable[[str], str] = input,
                  isatty: Callable[[], bool] | None = None, now: datetime | None = None,
                  loopback: bool = False) -> str:
    """Owner-only: approve one ticket's current revision for ``days`` days (store only; ticket JSON untouched).

    ``loopback=True`` grants localhost networking to the ticket's verification commands (shown in the prompt).
    """
    t = _find(ticket_id, tickets)
    if t.get("workflow_status") == "accepted":
        raise AuthorizationError(f"{t['id']} is already accepted")
    if not 1 <= int(days) <= 90:
        raise AuthorizationError("days must be between 1 and 90")
    perms = permissions or Permissions(allowed_paths=list(t.get("allowed_paths") or []), loopback=bool(loopback))
    now = _aware(now or _utcnow())
    expires = now + timedelta(days=int(days))
    store = store or ApprovalStore()
    require_owner_confirmation(
        t["id"], input_fn=input_fn, isatty=isatty,
        prompt=(f"Authorize {t['id']} '{t.get('title', '')}' until {_iso(expires)} with {_describe(perms)}.\n"
                f"Type {t['id']} to confirm: "))
    rec = store.approve(t, approved_by="owner", expires_at=expires, permissions=perms, now=now)
    return (f"{t['id']} authorized until {rec['expires_at']} (revision {rec['revision_hash'][:12]}); "
            f"store: {store.path}")


def cli_revoke(ticket_id: str, *, tickets: list[dict], store: ApprovalStore | None = None, reason: str = "",
               input_fn: Callable[[str], str] = input, isatty: Callable[[], bool] | None = None,
               now: datetime | None = None) -> str:
    """Owner-only: revoke a ticket approval (also blocks coverage through a chapter approval)."""
    t = _find(ticket_id, tickets)
    store = store or ApprovalStore()
    require_owner_confirmation(t["id"], input_fn=input_fn, isatty=isatty,
                               prompt=f"Revoke approval for {t['id']}. Type {t['id']} to confirm: ")
    store.revoke(t["id"], reason=reason, now=now)
    return f"{t['id']} approval revoked; store: {store.path}"


def cli_accept(ticket_id: str, *, tickets: list[dict], store: ApprovalStore | None = None,
               tickets_dir: Path = TICKETS_DIR, input_fn: Callable[[str], str] = input,
               isatty: Callable[[], bool] | None = None, now: datetime | None = None) -> str:
    """Owner-only: accept a verified ticket in review/completed.

    Records the acceptance in the approval store and rewrites ``tickets_dir/<ID>.json`` (atomically) with
    ``authorization.state = "authorized"``, an approval reference, the revision hash and
    ``workflow_status = "accepted"``.
    """
    t = _find(ticket_id, tickets)
    tid = t["id"]
    ver = (t.get("verification") or {}).get("status")
    if ver != "passed":
        raise AuthorizationError(f"{tid}: verification status is {ver!r}; only 'passed' tickets can be accepted")
    if t.get("workflow_status") not in ACCEPTABLE_STATUSES:
        raise AuthorizationError(f"{tid}: workflow_status is {t.get('workflow_status')!r}; "
                                 f"must be one of {list(ACCEPTABLE_STATUSES)}")
    fname = Path(str(t.get("_file") or f"{tid}.json")).name
    if fname != f"{tid}.json":
        raise AuthorizationError(f"{tid}: unexpected ticket file name {fname!r}")
    path = Path(tickets_dir) / fname
    try:
        on_disk = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuthorizationError(f"{tid}: cannot read {path}: {type(exc).__name__}") from None
    if on_disk.get("id") != tid or revision_hash(on_disk) != revision_hash(t):
        raise AuthorizationError(f"{tid}: ticket file changed on disk since it was loaded; reload and retry")
    if (on_disk.get("verification") or {}).get("status") != "passed" or \
            on_disk.get("workflow_status") not in ACCEPTABLE_STATUSES:
        raise AuthorizationError(f"{tid}: ticket file on disk is not in an acceptable state")
    store = store or ApprovalStore()
    require_owner_confirmation(
        tid, input_fn=input_fn, isatty=isatty,
        prompt=f"Accept {tid} '{t.get('title', '')}' as complete. Type {tid} to confirm: ")
    now = _aware(now or _utcnow())
    stamp = _iso(now)
    store.record_acceptance(on_disk, accepted_by="owner", now=now)
    auth = dict(on_disk.get("authorization") or {})
    auth.update(state="authorized", approval_reference=f"owner via devtools accept {stamp}",
                revision_hash=revision_hash(on_disk))
    auth.setdefault("expires_at", None)
    on_disk["authorization"] = auth
    on_disk["workflow_status"] = "accepted"
    on_disk["updated_at"] = stamp
    mode = path.stat().st_mode & 0o777
    _atomic_write(path, json.dumps(on_disk, indent=2, ensure_ascii=False) + "\n", mode)
    return f"{tid} accepted at {stamp}; wrote {path}"


# ----------------------------------------------------------------------------------- changed-path policy
def _store_paths() -> list[Path]:
    env = os.environ.get(APPROVAL_STORE_ENV)
    p = (Path(env) if env else DEFAULT_STORE).expanduser()
    try:
        p = p.resolve()
    except OSError:
        pass
    return [p, p.with_name(p.name + ".key")]


def _bad_relative(path: str) -> str | None:
    if not path or not path.strip():
        return "empty path"
    if "\x00" in path or "\\" in path:
        return "invalid characters in path"
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        return "absolute path"
    if ".." in PurePosixPath(path).parts:
        return "path traversal ('..')"
    return None


def _normalize(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    return path


def forbidden_reason(path: str, *, root: Path | None = None, store_paths: Iterable[Path] | None = None) -> str | None:
    """Why ``path`` (repo-relative) may never be changed by an agent, or ``None``."""
    bad = _bad_relative(path)
    if bad:
        return bad
    p = _normalize(path)
    low = p.lower()  # case-insensitive file systems: ".ENV", "Project/Tickets/" are the same files
    parts = PurePosixPath(low).parts
    if any(part in FORBIDDEN_PARTS for part in parts):
        return "Git metadata (.git/) is forbidden"
    if any(low == pre.rstrip("/") or low.startswith(pre) for pre in FORBIDDEN_PREFIXES):
        return "ticket files (project/tickets/) are owner-controlled"
    name = parts[-1] if parts else low
    if any(fnmatchcase(name, pat) for pat in FORBIDDEN_NAME_PATTERNS):
        return "secret-bearing file (.env, *.env, *.pem, *.key) is forbidden"
    base = (root or REPO_ROOT).resolve()
    try:
        target = (base / p).resolve()
    except OSError:
        return "unresolvable path"
    for sp in (list(store_paths) if store_paths is not None else _store_paths()):
        if str(target).lower() == str(Path(sp).expanduser().resolve()).lower():
            return "the approval store is owner-controlled"
    if target != base and base not in target.parents:
        return "path resolves outside the repository (symlink?)"
    return None


def check_changed_paths(allowed_paths: list[str], changed: list[str], *, root: Path | None = None,
                        store_paths: Iterable[Path] | None = None) -> list[str]:
    """Return violations for ``changed`` (repo-relative paths) against ``allowed_paths``.

    Allowed entries are exact file paths or directory prefixes ending in ``/``. Absolute paths, ``..`` and
    always-forbidden paths (.env, .env.*, *.pem, *.key, project/tickets/, .git/, the approval store) are
    rejected regardless of the allow-list. An empty list means no violations.
    """
    violations: list[str] = []
    allowed: list[str] = []
    for entry in allowed_paths or []:
        bad = _bad_relative(entry) if isinstance(entry, str) else "not a string"
        norm = _normalize(entry) if not bad else ""
        if bad or norm in ("", "/"):
            violations.append(f"invalid allowed_paths entry {entry!r}: {bad or 'matches everything'}")
            continue
        allowed.append(norm)
    store_list = list(store_paths) if store_paths is not None else None
    for path in changed:
        why = forbidden_reason(path, root=root, store_paths=store_list)
        if why:
            violations.append(f"{path}: {why}")
            continue
        p = _normalize(path)
        if not any(p.startswith(a) if a.endswith("/") else p == a for a in allowed):
            violations.append(f"{path}: outside allowed_paths {allowed}")
    return violations
