"""OS-level containment for agent sessions and verification runs (macOS ``sandbox-exec``).

The orchestrator runs two kinds of agent-influenced processes as the owner's user:
- the Claude Code implementation/review session, and
- the verification commands, which execute agent-authored code (tests, imported modules).

Without containment both could read the approval-store key and re-sign the store, rewrite orchestrator
state, plant code that runs later (``~/.zshrc``, ``~/.gitconfig``, LaunchAgents, ``.venv/bin/activate``,
the base interpreter's stdlib), read ``.env`` secrets or reach the network. On macOS they run under
``/usr/bin/sandbox-exec`` with a generated SBPL profile. Writes are DENY-BY-DEFAULT; SBPL applies the last
matching rule, so the profile is ordered from broad to specific:

    (allow default)                                   reads, process, IPC behave normally
    (deny file-write*)                                no writes anywhere ...
    (allow file-write* <allowlist>)                   ... except the repo, the temp dirs and a few devices
                                                      (+ Claude Code's own state dirs for session profiles)
    (deny file-write* <owner-controlled>)             ticket dir, .git, .venv, devtools/ (incl. __pycache__),
                                                      repo-root *.py/*.pyc/*.pth/*.so, top-level dirs named
                                                      like stdlib modules (session also: memory dirs)
    (deny file-write* (literal <dir>))                the repo dir, the store/state/ticket dirs and EVERY
                                                      ancestor of them: no rename/move of a parent
    (deny file-read* file-write* <protected dirs>)    approval-store dir, orchestrator state dir
    (deny file-read-data <secrets>)                   ~/.ssh, ~/.aws, ... (+ verification: ~/.claude, ~/.docker)
    (deny file-read-data file-write* <.env regex>)    .env*, *.env anywhere below the repo: no read, no
                                                      hardlink/rename/edit
    (deny network*)                                   verification: unless the approval grants network;
    (allow network* localhost)                        only with the approval's ``loopback`` permission

Writable for VERIFICATION (``verification_policy``): the repository (minus the re-denied paths),
``realpath($TMPDIR)``, ``/private/tmp``, ``/private/var/folders`` and ``/dev/null``, ``/dev/zero``,
``/dev/tty*``, ``/dev/stdout``, ``/dev/stderr``, ``/dev/fd/*``, ``/dev/dtracehelper``. Everything else
(``$HOME``, the store, the state dir, the base interpreter, ``.venv``) is read-only.

Writable for the CLAUDE SESSION (``session_policy``): the same, plus exactly what Claude Code writes for
itself: ``~/.claude/{projects,sessions,session-env,shell-snapshots,file-history,cache,backups,state,todos,
statsig,debug}``, ``~/.claude/.last-*``, ``~/.claude.json`` (+ its ``.backup``/temp siblings),
``~/.cache/claude``, ``~/.local/state/claude`` and ``~/Library/Caches/claude-cli-nodejs``. NOT writable:
``~/.claude/settings*.json``, ``~/.claude/hooks``, ``~/.claude/{agents,commands,skills,plugins}``,
``~/.claude/CLAUDE.md``, ``~/.claude/projects/*/memory`` and ``~/.local/share/claude`` (the installed
binaries; auto-update fails closed).

``devtools/`` and repository-root modules are denied because the orchestrator and the owner's CLI run them
UNSANDBOXED (``python -m devtools`` puts the checkout root ahead of the standard library, and an
unchecked-hash ``.pyc`` in ``devtools/__pycache__`` is loaded without looking at the source). By design the
orchestrator therefore cannot implement tickets that change ``devtools/`` (chapter 02) or root ``*.py``
files such as a root ``conftest.py``.

Named exceptions (what remains writable for the session and why it is accepted):
- ``~/.claude.json`` holds Claude Code's per-user/per-project UI state (it also lists MCP servers and
  trust flags). The CLI rewrites it on every start, so it cannot be denied. The orchestrator starts every
  session with ``--strict-mcp-config``, explicit ``--allowedTools``/``--disallowedTools`` and
  ``--restricted``, so entries written there do not widen later orchestrated sessions; an interactive
  session the owner starts by hand would read them.
- ``~/.claude/projects/<project>/`` transcripts and ``~/.claude/file-history``: written by the CLI.

What this does NOT guarantee (stated honestly):
- ``sandbox-exec`` is deprecated by Apple (still shipped and functional on this macOS); behaviour may change.
- Reads are allow-default: files under $HOME other than the listed secrets stay readable; the keychain and
  other services reachable over IPC/mach are not restricted; other processes of the user are reachable.
- A fully detached process (``setsid``) started by a test can outlive the verification run. It is still
  confined by the same profile (writes only inside the repo and temp dirs); the orchestrator detects its
  repo edits by requiring the record-time snapshot to equal what the reviewer saw and by checking the
  staged Git blobs before committing.
- The Claude session profile is checked against the CLI's start-up (``claude --version``); a full session
  was not run in tests (no model calls), so a write the CLI needs and this list misses fails closed.
- Code under the profile cannot apply a sandbox itself (macOS refuses nested ``sandbox-exec``: "sandbox_apply:
  Operation not permitted"), so tests that start their own ``sandbox-exec`` fail under verification.
- Not available on Linux/Windows; there the orchestrator refuses real runs unless ``--unsandboxed`` is given.
- The in-process ``MockAdapter`` is test code and is never sandboxed.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
#: Secret-bearing files under $HOME denied for reading (data only; metadata stays visible).
HOME_SECRETS = (".ssh", ".aws", ".netrc", ".gnupg", ".config/gh", ".docker", ".pypirc", ".claude/ide")
#: Additionally unreadable for verification commands (tests have no business reading Claude Code state).
VERIFICATION_HOME_DENY_READ = (".claude", ".claude.json", ".claude.json.backup")
#: Devices every profile may write.
DEVICE_WRITE_LITERALS = ("/dev/null", "/dev/zero", "/dev/tty", "/dev/stdout", "/dev/stderr", "/dev/dtracehelper")
DEVICE_WRITE_SUBPATHS = ("/dev/fd",)
DEVICE_WRITE_REGEXES = ("^/dev/ttys[0-9]+$",)
#: Temp locations writable by default (plus realpath($TMPDIR)).
TMP_WRITE_PATHS = ("/private/tmp", "/private/var/folders")
#: Claude Code's own state (relative to $HOME), writable only in the session profile.
CLAUDE_WRITE_DIRS = (".claude/projects", ".claude/sessions", ".claude/session-env", ".claude/shell-snapshots",
                     ".claude/file-history", ".claude/cache", ".claude/backups", ".claude/state", ".claude/todos",
                     ".claude/statsig", ".claude/debug", ".cache/claude", ".local/state/claude",
                     "Library/Caches/claude-cli-nodejs")


#: sandbox-exec fails to parse regex strings above roughly 1 KB (measured: 1005 ok, 1028 rejected).
MAX_SBPL_REGEX = 1000


def available() -> bool:
    return sys.platform == "darwin" and os.access(SANDBOX_EXEC, os.X_OK)


def _real(p: Path | str) -> str:
    return os.path.realpath(os.path.expanduser(str(p)))


def _sbpl_string(s: str) -> str:
    """Quote a path for SBPL. Characters that could end the string or the rule are refused (fail closed)."""
    if any(c in s for c in '"\\\n\r\x00'):
        raise ValueError(f"unsupported character in sandbox path {s!r}")
    return f'"{s}"'


def _regex_escape(s: str) -> str:
    if any(c in s for c in '"\\\n\r\x00'):
        raise ValueError(f"unsupported character in sandbox path {s!r}")
    out = []
    for c in s:
        if c in ".^$*+?()[]{}|":
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def _regex(rx: str) -> str:
    if any(c in rx for c in '"\n\r\x00'):
        raise ValueError(f"unsupported character in sandbox regex {rx!r}")
    if len(rx) > MAX_SBPL_REGEX:
        raise ValueError(f"sandbox regex longer than {MAX_SBPL_REGEX} characters (sandbox-exec would reject it)")
    return f'(regex #"{rx}")'


def _ancestors(path: str) -> list[str]:
    p = Path(path)
    return [str(a) for a in p.parents]


def env_file_regex(root: Path | str) -> str:
    """Regex for ``.env``, ``.env.*`` and ``*.env`` files anywhere below ``root`` (case-insensitive name)."""
    r = _regex_escape(_real(root))
    return f"^{r}/(.*/)?(\\.[eE][nN][vV][^/]*|[^/]*\\.[eE][nN][vV])$"


@dataclass
class SandboxPolicy:
    deny_read_write: list[Path] = field(default_factory=list)   # subpaths: no read, no write
    deny_write: list[Path] = field(default_factory=list)        # subpaths: no write (re-denied after allow)
    deny_read_files: list[Path] = field(default_factory=list)   # subpaths: no data reads
    secret_env_root: Path | None = None                         # .env* / *.env below: no read, no write
    network: bool = False
    loopback: bool = False      # with network denied: still allow TCP/UDP to/from localhost (owner-granted)
    allow_write: list[Path] = field(default_factory=list)       # subpaths writable (writes are deny-by-default)
    allow_write_regex: list[str] = field(default_factory=list)  # raw SBPL regexes writable
    deny_write_regex: list[str] = field(default_factory=list)   # raw SBPL regexes re-denied
    deny_read_regex: list[str] = field(default_factory=list)    # raw SBPL regexes: no data reads
    protect: list[Path] = field(default_factory=list)           # literal: path and every ancestor unwritable
    allow_tmp: bool = True                                      # realpath($TMPDIR), /private/tmp, /private/var/folders

    def write_allowlist(self) -> list[str]:
        paths = [_real(p) for p in self.allow_write]
        if self.allow_tmp:
            paths += list(TMP_WRITE_PATHS)
            tmpdir = os.environ.get("TMPDIR")
            if tmpdir:
                paths.append(_real(tmpdir))
        return list(dict.fromkeys(paths))

    def protected_literals(self) -> list[str]:
        out: list[str] = []
        roots = [*self.protect, *self.deny_read_write]
        if self.secret_env_root is not None:
            roots.append(self.secret_env_root)
        for p in roots:
            rp = _real(p)
            out += [rp, *_ancestors(rp)]
        return list(dict.fromkeys(out))

    def profile(self) -> str:
        lines = ["(version 1)", "(allow default)", "(deny file-write*)"]
        dev = [f"(literal {_sbpl_string(d)})" for d in DEVICE_WRITE_LITERALS]
        dev += [f"(subpath {_sbpl_string(d)})" for d in DEVICE_WRITE_SUBPATHS]
        dev += [_regex(r) for r in DEVICE_WRITE_REGEXES]
        lines.append(f"(allow file-write* {' '.join(dev)})")
        for p in self.write_allowlist():
            lines.append(f"(allow file-write* (subpath {_sbpl_string(p)}))")
        for rx in self.allow_write_regex:
            lines.append(f"(allow file-write* {_regex(rx)})")
        for p in self.deny_write:
            lines.append(f"(deny file-write* (subpath {_sbpl_string(_real(p))}))")
        for rx in self.deny_write_regex:
            lines.append(f"(deny file-write* {_regex(rx)})")
        for p in self.protected_literals():
            lines.append(f"(deny file-write* (literal {_sbpl_string(p)}))")
        for p in self.deny_read_write:
            lines.append(f"(deny file-read* file-write* (subpath {_sbpl_string(_real(p))}))")
        for p in self.deny_read_files:
            lines.append(f"(deny file-read-data (subpath {_sbpl_string(_real(p))}))")
        for rx in self.deny_read_regex:
            lines.append(f"(deny file-read-data {_regex(rx)})")
        if self.secret_env_root is not None:
            lines.append(f"(deny file-read-data file-write* {_regex(env_file_regex(self.secret_env_root))})")
        if not self.network:
            lines.append("(deny network*)")
            if self.loopback:  # later rules win in SBPL; unix sockets (e.g. docker.sock) stay denied
                lines.append('(allow network* (remote ip "localhost:*"))')
                lines.append('(allow network* (local ip "localhost:*"))')
        return "\n".join(lines) + "\n"


def home_dir(home: Path | None = None) -> Path:
    return Path(home or os.path.expanduser("~"))


def home_secret_paths(home: Path | None = None) -> list[Path]:
    h = home_dir(home)
    return [h / p for p in HOME_SECRETS]


def orchestrator_code_regexes(repo_root: Path | str) -> list[str]:
    """Regexes for repo paths that the UNSANDBOXED orchestrator would import or execute.

    Repository-root ``*.py``/``*.pyc``/``*.pyo``/``*.pyw``/``*.pth``/``*.so`` files (any name) and top-level
    entries named like any importable module (stdlib, site-packages, known optional imports; see
    :func:`devtools.startup_check.shadow_names`): with ``python -m devtools`` the checkout root comes before
    the standard library and site-packages on ``sys.path``.
    """
    r = _regex_escape(_real(repo_root))
    from .startup_check import shadow_names

    names = sorted(n for n in shadow_names() if all(c.isalnum() or c == "_" for c in n))
    out = [f"^{r}/[^/]+\\.([pP][yY][cCoOwW]?|[pP][tT][hH]|[sS][oO])$"]
    chunk: list[str] = []
    for n in names:  # sandbox-exec rejects regex strings longer than ~1 KB: split the alternation
        if chunk and len(r) + len("|".join(chunk + [n])) > MAX_SBPL_REGEX - 20:
            out.append(f"^{r}/({'|'.join(chunk)})(/.*)?$")
            chunk = []
        chunk.append(n)
    if chunk:
        out.append(f"^{r}/({'|'.join(chunk)})(/.*)?$")
    return out


def _base(repo_root: Path, tickets_dir: Path | None, deny_read_write, deny_write) -> dict:
    repo = Path(repo_root)
    tickets = Path(tickets_dir) if tickets_dir is not None else repo / "project" / "tickets"
    rw = list(dict.fromkeys(Path(p) for p in deny_read_write))
    w = list(dict.fromkeys([repo / ".git", repo / ".venv", repo / "devtools", tickets,
                            *(Path(p) for p in deny_write)]))
    return dict(allow_write=[repo], deny_write=w, deny_read_write=rw, protect=[repo, tickets, *rw],
                secret_env_root=repo, deny_write_regex=orchestrator_code_regexes(repo))


def verification_policy(repo_root: Path, *, tickets_dir: Path | None = None, deny_read_write=(), deny_write=(),
                        network: bool = False, loopback: bool = False, home: Path | None = None) -> SandboxPolicy:
    """Profile for verification commands (agent-authored tests). No network unless granted."""
    h = home_dir(home)
    claude_json = _regex_escape(_real(h / ".claude.json"))
    return SandboxPolicy(**_base(repo_root, tickets_dir, deny_read_write, deny_write),
                         deny_read_files=[*home_secret_paths(h), *(h / p for p in VERIFICATION_HOME_DENY_READ)],
                         deny_read_regex=[f"^{claude_json}([.][^/]*)?$"], network=network, loopback=loopback)


def session_policy(repo_root: Path, *, tickets_dir: Path | None = None, deny_read_write=(), deny_write=(),
                   home: Path | None = None) -> SandboxPolicy:
    """Profile for the Claude Code session: network on (the API), writes limited as documented above."""
    h = home_dir(home)
    hr = _regex_escape(_real(h))
    pol = SandboxPolicy(**_base(repo_root, tickets_dir, deny_read_write, deny_write),
                        deny_read_files=home_secret_paths(h), network=True)
    pol.allow_write += [h / d for d in CLAUDE_WRITE_DIRS]
    pol.allow_write_regex += [f"^{hr}/\\.claude\\.json([.][^/]*)?$", f"^{hr}/\\.claude/\\.last-[^/]*$"]
    pol.deny_write_regex += [f"^{hr}/\\.claude/projects/[^/]+/memory(/.*)?$"]
    return pol


def wrap(argv: list[str], profile: str | None) -> list[str]:
    """Prefix ``argv`` with sandbox-exec and the profile (no shell involved)."""
    if not profile:
        return list(argv)
    return [SANDBOX_EXEC, "-p", profile, *argv]
