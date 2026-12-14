"""Exploratory (NOT part of the frozen protocol, D-013): SEC-016/017 remediation on mode-C confirmed findings.

Usage: python scripts/remediation_exploratory.py <eval-run-dir> <out-dir> [--repeat 0]

For every finding that mode C (combined) CONFIRMED in the given repeat, propose a patch (SEC-016) and verify it
with a generated regression test in the sandbox (SEC-017). The model sees only the finding and the case snapshot;
benchmark labels are read afterwards from the run's own scoring (records.json) to report whether the finding was a
true positive. Results: <out-dir>/remediation.json and summary.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("out_dir")
    ap.add_argument("--repeat", type=int, default=0)
    a = ap.parse_args(argv)

    from security_agent.cli import _load_dotenv
    _load_dotenv()
    from security_agent.config import Settings
    from security_agent.findings import RunResult
    from security_agent.llm import make_backend
    from security_agent.patch_verify import sandbox_available, verify_with_generated_test
    from security_agent.remediation import propose_patch

    run_dir, out = Path(a.run_dir), Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    records = json.loads((run_dir / "records.json").read_text())["combined"]
    backend = make_backend(Settings.from_env())
    rows = []
    for rec in records:
        if rec["repeat"] != a.repeat or rec["status"] != "completed":
            continue
        res = RunResult.model_validate(json.loads(
            (run_dir / "runs" / rec["case_id"] / rec["run_id"] / "result.json").read_text()))
        tp_ids = {fid for inst in rec["score"]["instances"] if inst["outcome"] == "TP" for fid in inst["matched_findings"]}
        for f in res.findings:
            if f.status.value != "confirmed":
                continue
            p = propose_patch(f, res.snapshot["root"], backend)
            v = verify_with_generated_test(f, res.snapshot["root"], p, backend)
            row = {"case_id": rec["case_id"], "finding_id": f.id, "category": f.category.value,
                   "true_positive": f.id in tp_ids, "proposal": p.status, "proposal_reason": p.reason,
                   "verification": v.status, "verification_reason": v.reason,
                   "test_attempts": v.checks.get("test_attempts"),
                   "original_tail": v.checks.get("regression_test", {}).get("original_tail", "")[-600:],
                   "patched_tail": v.checks.get("regression_test", {}).get("patched_tail", "")[-600:], "diff": p.diff if p.status == "proposed" else None}
            rows.append(row)
            print(f"{row['case_id']} {row['category']} tp={row['true_positive']} proposal={row['proposal']} "
                  f"verification={row['verification']} ({row['verification_reason'][:70]})", flush=True)
    (out / "remediation.json").write_text(json.dumps({"run_dir": str(run_dir), "repeat": a.repeat,
                                                      "model": Settings.from_env().model_name,
                                                      "sandbox": sandbox_available(), "rows": rows}, indent=2))
    n = len(rows)
    prop = sum(r["proposal"] == "proposed" for r in rows)
    ver = sum(r["verification"] == "verified" for r in rows)
    lines = ["# Exploratory remediation on mode-C confirmed findings", "",
             "Not part of the frozen protocol (D-013); exploratory, n is small. Labels were not in model context.", "",
             f"Run: `{run_dir}` repeat {a.repeat}. Confirmed findings: {n}. Patches proposed: {prop}/{n}. "
             f"Verified in sandbox: {ver}/{n}.", "",
             "| case | category | TP | proposal | verification | reason |", "|---|---|---|---|---|---|"]
    lines += [f"| {r['case_id']} | {r['category']} | {r['true_positive']} | {r['proposal']} | {r['verification']} | "
              f"{r['verification_reason'][:90]} |" for r in rows]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print(f"confirmed={n} proposed={prop} verified={ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
