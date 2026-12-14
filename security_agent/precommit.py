"""Pre-commit check: only the fast scanner (Bandit) on the staged Python files (lecturer's optional extension).

Used by `.pre-commit-config.yaml` (pre-commit passes the staged file names) or by the plain git hook installed with
`bash scripts/install_pre_commit_hook.sh`. Blocks the commit when Bandit reports a finding of severity >= the
threshold (default HIGH) with confidence >= MEDIUM; lower findings are printed as warnings. No model, no network.
Bypass for a single commit (e.g. a deliberate test fixture): `git commit --no-verify`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .scanners import _scanner_env, _tool_path

ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def check(files: list[str], threshold: str = "HIGH", timeout_s: int = 60) -> tuple[int, list[str]]:
    """(exit code, report lines) for the given files; only existing *.py files are scanned."""
    py = [f for f in files if f.endswith(".py") and Path(f).is_file() and not Path(f).is_symlink()]
    if not py:
        return 0, []
    exe = _tool_path("bandit")
    if not exe:
        return 2, ["pre-commit security check: bandit not found (pip install bandit)"]
    try:
        proc = subprocess.run([exe, "-f", "json", "-q", *py], capture_output=True, text=True, timeout=timeout_s,
                              env=_scanner_env(), check=False)
        data = json.loads(proc.stdout or "{}")
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return 2, [f"pre-commit security check could not run: {exc}"]
    block, warn = [], []
    for r in data.get("results", []):
        sev, conf = str(r.get("issue_severity", "")).upper(), str(r.get("issue_confidence", "")).upper()
        line = (f"{r.get('filename')}:{r.get('line_number')}: {r.get('test_id')} {r.get('issue_text', '')} "
                f"[severity {sev}, confidence {conf}]")
        (block if ORDER.get(sev, 0) >= ORDER[threshold] and ORDER.get(conf, 0) >= ORDER["MEDIUM"] else warn).append(line)
    lines = [f"BLOCK {x}" for x in block] + [f"warn  {x}" for x in warn]
    if block:
        lines.append(f"pre-commit security check: {len(block)} blocking finding(s). Fix them, or commit with "
                     "--no-verify if this is deliberate (e.g. a test fixture).")
    return (1 if block else 0), lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fast Bandit check on staged Python files.")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--threshold", choices=list(ORDER), default="HIGH")
    a = ap.parse_args(argv)
    code, lines = check(a.files, a.threshold)
    for ln in lines:
        print(ln)
    return code


if __name__ == "__main__":
    sys.exit(main())
