"""Fetch a pinned checkout of the Semgrep community rules into .cache/semgrep-rules (not committed).

The rules are under the Semgrep Rules License v1.0 (not OSI open source); they are therefore
downloaded locally instead of being vendored into this repository. Pinning a commit makes the
stock baseline reproducible offline.

    python scripts/fetch_semgrep_rules.py            # pinned commit below
    python scripts/fetch_semgrep_rules.py --commit <sha>
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "42b26ef1bb1f6335270e25cc27133deb16edd416"  # semgrep/semgrep-rules default branch, 2026-12-13
REPO = "https://github.com/semgrep/semgrep-rules.git"
DEST = Path(__file__).resolve().parent.parent / ".cache" / "semgrep-rules"


def run(*args, cwd=None):
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--commit", default=PINNED_COMMIT)
    a = p.parse_args()
    if DEST.exists():
        shutil.rmtree(DEST)
    DEST.mkdir(parents=True)
    run("init", "-q", cwd=DEST)
    run("remote", "add", "origin", REPO, cwd=DEST)
    run("fetch", "-q", "--depth", "1", "origin", a.commit, cwd=DEST)
    run("checkout", "-q", "--detach", "FETCH_HEAD", cwd=DEST)
    print(f"Semgrep rules at {a.commit} in {DEST}. Stock rule set used by the agent: {DEST / 'python'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
