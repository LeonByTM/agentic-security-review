"""Dependency audit with pip-audit (lecturer's suggestion; optional, separate from modes A/B/C).

`python -m security_agent.deps <repo-path> [--out deps.json]`

Finds `requirements*.txt` files in the repository (regular files only, no symlinks, size-limited) and audits the
exactly pinned entries (`name==version`) against the PyPA advisory database with pip-audit in `--no-deps
--disable-pip` mode: nothing from the repository is installed or executed. Entries that are not exactly pinned
(ranges, URLs, `-r`/`-e` options, markers) are reported as not checked instead of being guessed. Needs network
access to the advisory service; package names and versions are sent there, nothing else.
Exit code: 0 no known vulnerabilities, 1 vulnerabilities found, 2 audit could not run.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .safety import PathViolation, resolve_under
from .scanners import _scanner_env, _tool_path

MAX_REQ_BYTES = 200_000
MAX_REQ_FILES = 20
PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9,._-]+\])?==([A-Za-z0-9._+!-]+)$")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "site-packages"}


@dataclass
class DependencyVuln:
    file: str
    package: str
    version: str
    vuln_id: str
    aliases: list[str] = field(default_factory=list)
    fix_versions: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class DependencyAudit:
    ok: bool
    files: list[str] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    vulns: list[DependencyVuln] = field(default_factory=list)
    error: str | None = None
    tool_version: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def find_requirement_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("requirements*.txt")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            safe = resolve_under(root, rel.as_posix())  # refuses symlinks on the path
        except (PathViolation, ValueError, OSError):
            continue
        if safe.is_file() and safe.stat().st_size <= MAX_REQ_BYTES:
            out.append(rel.as_posix())
        if len(out) >= MAX_REQ_FILES:
            break
    return out


def split_pins(text: str) -> tuple[list[str], list[str]]:
    """(exactly pinned 'name==version' lines, other non-empty requirement lines)."""
    pinned, other = [], []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if PIN_RE.match(line):
            pinned.append(line)
        else:
            other.append(line[:120])
    return pinned, other


def audit(root: str | Path, timeout_s: int = 180) -> DependencyAudit:
    root = Path(root)
    exe = _tool_path("pip-audit")
    if not exe:
        return DependencyAudit(ok=False, error="pip-audit executable not found (pip install pip-audit)")
    res = DependencyAudit(ok=True, files=find_requirement_files(root))
    for rel in res.files:
        pinned, other = split_pins((root / rel).read_text(encoding="utf-8", errors="replace"))
        res.not_checked += [f"{rel}: {o}" for o in other]
        if not pinned:
            continue
        res.checked += [f"{rel}: {p}" for p in pinned]
        with tempfile.TemporaryDirectory(prefix="deps-") as tmp:
            req = Path(tmp) / "pinned.txt"
            req.write_text("\n".join(pinned) + "\n")
            cmd = [exe, "-r", str(req), "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, env=_scanner_env(),
                                      cwd=tmp, check=False)
            except subprocess.TimeoutExpired:
                return DependencyAudit(ok=False, files=res.files, error=f"pip-audit timed out on {rel}")
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            return DependencyAudit(ok=False, files=res.files,
                                   error=f"pip-audit failed on {rel} (exit {proc.returncode}): {(proc.stderr or '')[-300:]}")
        for dep in data.get("dependencies", []):
            for v in dep.get("vulns", []):
                res.vulns.append(DependencyVuln(rel, dep.get("name", ""), dep.get("version", ""), v.get("id", ""),
                                                list(v.get("aliases", []))[:5], list(v.get("fix_versions", []))[:5],
                                                (v.get("description") or "")[:300]))
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit pinned dependencies with pip-audit (nothing is installed).")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--out", help="write the JSON report here")
    a = ap.parse_args(argv)
    r = audit(a.path)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(r.to_dict(), indent=2))
    if not r.ok:
        print(f"dependency audit could not run: {r.error}")
        return 2
    print(f"requirement files: {len(r.files)}; pinned packages checked: {len(r.checked)}; "
          f"not checked (not exactly pinned): {len(r.not_checked)}")
    seen = set()
    for v in r.vulns:
        key = (v.package, v.version, v.vuln_id)
        if key in seen:
            continue
        seen.add(key)
        fix = ", ".join(v.fix_versions) or "no fixed version listed"
        print(f"  {v.package}=={v.version}: {v.vuln_id} ({', '.join(v.aliases) or 'no alias'}) -> fix: {fix}")
    print("no known vulnerabilities in the checked packages" if not r.vulns else f"{len(seen)} known vulnerabilities")
    return 1 if r.vulns else 0


if __name__ == "__main__":
    sys.exit(main())
