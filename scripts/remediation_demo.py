"""Remediation demo (illustrative; bugs planted by the project authors, NOT a benchmark).

Usage: python scripts/remediation_demo.py [--only notes_app] [--rounds 3] [--no-verify] [--out <dir>]
(Live demo: `--only notes_app` takes a few minutes; the full set with 3 rounds takes about an hour.)

Per case:
  1. scan the original with mode A (Bandit + Semgrep) and mode C (agent);
  2. for every finding the agent CONFIRMED: propose a patch (SEC-016) and verify it with a generated
     regression test in the sandbox (SEC-017);
  3. apply all proposed patches to a copy (cumulatively; a patch that no longer applies is skipped);
  4. scan the patched copy again with mode A and mode C.
The planted-bug list (evaluation/remediation_demo/planted.json) is used only afterwards, for scoring;
it never enters model context. Output: <out>/demo.json and <out>/summary.md.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _matches(f, bug: dict, tol: int) -> bool:
    return f.path == bug["path"] and f.category.value in bug["categories"] and abs(f.start_line - bug["line"]) <= tol


def _hits(findings, bugs, tol, confirmed_only: bool) -> set[str]:
    out = set()
    for f in findings:
        if confirmed_only and f.status.value != "confirmed":
            continue
        out |= {b["id"] for b in bugs if _matches(f, b, tol)}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default=str(ROOT / "evaluation/remediation_demo/cases"))
    ap.add_argument("--planted", default=str(ROOT / "evaluation/remediation_demo/planted.json"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--only", action="append", default=None, help="run only this case (repeatable), e.g. notes_app")
    ap.add_argument("--rounds", type=int, default=1, help="patch/re-scan rounds (stops early when the agent "
                    "confirms nothing)")
    ap.add_argument("--no-verify", dest="verify", action="store_false", help="skip sandbox verification")
    a = ap.parse_args(argv)

    from security_agent.cli import _load_dotenv
    _load_dotenv()
    from security_agent.config import Settings
    from security_agent.llm import make_backend
    from security_agent.patch_verify import sandbox_available, verify_with_generated_test
    from security_agent.pipeline import run_mode
    from security_agent.remediation import PatchError, _apply_hunks, parse_unified_diff, propose_patch
    from security_agent.snapshot import snapshot_local

    settings = Settings.from_env()
    backend = make_backend(settings)
    planted = json.loads(Path(a.planted).read_text())
    tol_before, tol_after = int(planted.get("line_tolerance", 5)), 12  # lines shift after patching
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(a.out or ROOT / "evaluation/results/remediation-demo" / f"demo-{stamp}")
    out.mkdir(parents=True, exist_ok=True)
    store = ROOT / ".devstate" / "snapshots"
    work = Path(tempfile.mkdtemp(prefix="remdemo-"))
    report = {"run_at": stamp, "rounds": a.rounds, "model": settings.model_name, "sandbox": sandbox_available(),
              "note": "illustrative; planted bugs; not a benchmark", "cases": []}
    try:
        for case_dir in sorted(p for p in Path(a.cases).iterdir() if p.is_dir() and (not a.only or p.name in a.only)):
            case = case_dir.name
            bugs = [b for b in planted["bugs"] if b["case"] == case]
            print(f"== {case}", flush=True)
            current = work / case / "r0"
            shutil.copytree(case_dir, current)
            rounds, fixes = [], []
            for rnd in range(a.rounds + 1):
                snap = snapshot_local(current, store, settings.limits)
                tag = f"round{rnd}"
                ra = run_mode(snap, "scanner", settings, out / "runs" / case / tag)
                rc = run_mode(snap, "combined", settings, out / "runs" / case / tag, backend=backend)
                tol = tol_before if rnd == 0 else tol_after
                confirmed = [f for f in rc.findings if f.status.value == "confirmed"]
                rounds.append({"round": rnd, "scanner_status": ra.status, "agent_status": rc.status,
                               "scanner_findings": len(ra.findings), "agent_confirmed": len(confirmed),
                               "scanner_hits": sorted(_hits(ra.findings, bugs, tol, False)),
                               "agent_hits": sorted(_hits(rc.findings, bugs, tol, True))})
                print(f"   round {rnd}: scanner {len(ra.findings)} findings, agent {len(confirmed)} confirmed; "
                      f"planted still found: scanner {rounds[-1]['scanner_hits']} agent {rounds[-1]['agent_hits']}",
                      flush=True)
                if rnd == a.rounds or not confirmed:
                    break
                nxt = work / case / f"r{rnd + 1}"
                shutil.copytree(current, nxt)
                for f in confirmed:
                    p = propose_patch(f, snap.root, backend)
                    v = verify_with_generated_test(f, snap.root, p, backend) if a.verify else None
                    applied = False
                    if p.status == "proposed":
                        try:
                            for fp in parse_unified_diff(p.diff):
                                target = nxt / fp.path
                                target.write_text(_apply_hunks(target.read_text(), fp.hunks, fp.path))
                            applied = True
                        except (PatchError, OSError):
                            applied = False
                    fixes.append({"round": rnd, "finding_id": f.id, "category": f.category.value, "path": f.path,
                                  "line": f.start_line, "planted": [b["id"] for b in bugs if _matches(f, b, tol)],
                                  "proposal": p.status, "proposal_reason": p.reason,
                                  "verification": v.status if v else "skipped",
                                  "verification_reason": v.reason if v else "", "applied_cumulatively": applied,
                                  "diff": p.diff if p.status == "proposed" else None})
                    print(f"     fix {f.category.value}:{f.start_line} proposal={p.status} "
                          f"verification={v.status if v else 'skipped'} applied={applied}", flush=True)
                current = nxt
            first, last = rounds[0], rounds[-1]
            rows = []
            for b in bugs:
                fx = [x for x in fixes if b["id"] in x["planted"]]
                rows.append({"bug": b["id"], "category": b["categories"][0],
                             "scanner_before": b["id"] in first["scanner_hits"],
                             "agent_before": b["id"] in first["agent_hits"],
                             "scanner_after": b["id"] in last["scanner_hits"],
                             "agent_after": b["id"] in last["agent_hits"],
                             "patch_proposed": any(x["proposal"] == "proposed" for x in fx),
                             "patch_verified": any(x["verification"] == "verified" for x in fx),
                             "patch_applied": any(x["applied_cumulatively"] for x in fx),
                             "rounds_reported": [r["round"] for r in rounds
                                                 if b["id"] in r["scanner_hits"] or b["id"] in r["agent_hits"]]})
            report["cases"].append({"case": case, "rounds": rounds, "bugs": rows, "fixes": fixes})
    finally:
        shutil.rmtree(work, ignore_errors=True)
    (out / "demo.json").write_text(json.dumps(report, indent=2))
    (out / "summary.md").write_text(_summary(report))
    print(f"written {out}")
    return 0


def _round_counts(report: dict, k: int) -> str:
    """Planted bugs reported in the round-k scan; a case that stopped early keeps its last scan."""
    sc = ag = either = 0
    for c in report["cases"]:
        r = c["rounds"][min(k, len(c["rounds"]) - 1)]
        sc += len(r["scanner_hits"])
        ag += len(r["agent_hits"])
        either += len(set(r["scanner_hits"]) | set(r["agent_hits"]))
    return f"{sc} / {ag} / {either}"


def _summary(report: dict) -> str:
    rows = [r for c in report["cases"] for r in c["bugs"]]
    n = len(rows)

    def cnt(k):
        return sum(r[k] for r in rows)

    found = [r for r in rows if r["agent_before"] or r["scanner_before"]]
    yes = {True: "yes", False: "–"}
    lines = [
        "# Remediation demo: find → patch → verify → re-scan", "",
        f"Illustrative only: {n} bugs planted by the project authors in 6 small apps (not a benchmark; we wrote both "
        f"the bugs and the tool). Model {report['model']}; sandbox {report['sandbox']}; run {report['run_at']}.", "",
        f"- Found before patching: scanner {cnt('scanner_before')}/{n}, agent (confirmed) {cnt('agent_before')}/{n}, "
        f"either {len(found)}/{n}",
        f"- Patch proposed: {cnt('patch_proposed')}/{n}; verified by generated regression test: {cnt('patch_verified')}/{n}",
        f"- Still reported after patching: scanner {cnt('scanner_after')}/{n}, agent {cnt('agent_after')}/{n}",
        f"- Rounds: up to {report.get('rounds', 1)} (stop early when the agent confirms nothing)",
        *[f"  - round {k} scan: planted bugs reported (scanner / agent / either): {_round_counts(report, k)}"
          for k in range(report.get("rounds", 1) + 1)],
        "", "A bug no longer reported after patching is evidence, not proof, that it was fixed.", "",
        "| bug | category | scanner before | agent before | patch | verified | scanner after | agent after |",
        "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['bug']} | {r['category']} | {yes[r['scanner_before']]} | {yes[r['agent_before']]} | "
                     f"{yes[r['patch_proposed']]} | {yes[r['patch_verified']]} | {yes[r['scanner_after']]} | "
                     f"{yes[r['agent_after']]} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
