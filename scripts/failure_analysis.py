"""Failure analysis of an evaluation output directory (EVAL-004). Read-only; prints Markdown.

For every false negative / false positive it reports what the run produced at the labelled location
(no finding = the instance was never nominated/reported; dismissed / uncertain / confirmed otherwise),
plus stop reasons, abstention-inclusive recall and cost per run. Analysis only: it must never be used to
tune prompts or heuristics on the held-out benchmark (docs/EVALUATION.md).

Usage: python scripts/failure_analysis.py <eval-output-dir> <ground_truth.json> [> analysis.md]
"""

from __future__ import annotations

import collections
import json
import statistics
import sys
from pathlib import Path


def overlaps(f: dict, loc: dict, tol: int) -> bool:
    return f["path"] == loc["path"] and f["start_line"] <= loc["end_line"] + tol and f["end_line"] >= loc["start_line"] - tol


def main(out_dir: Path, gt_path: Path) -> None:
    gt = json.loads(gt_path.read_text())
    tol = int(gt.get("matching_tolerance_lines", 5))
    cases = {c["case_id"]: c for c in gt["cases"]}
    records = json.loads((out_dir / "records.json").read_text())
    print(f"# Failure analysis — `{out_dir.name}`\n")
    print(f"Ground truth: `{gt_path}` (label review: {gt.get('label_review', {}).get('status', 'n/a')}). "
          f"Matching tolerance ±{tol} lines. Counts below are summed over all repeats.\n")
    for mode, recs in records.items():
        causes, stops, rows = collections.Counter(), collections.Counter(), []
        tokens, secs, unc_tp, tp = [], [], 0, 0
        for rec in recs:
            run = next((out_dir / "runs" / rec["case_id"]).glob(f"{rec['run_id']}/result.json"), None)
            res = json.loads(run.read_text()) if run else {"findings": [], "coverage": {}}
            for k, v in (res.get("coverage") or {}).get("stop_reasons", {}).items():
                stops[k] += v
            if rec.get("usage", {}).get("total_tokens") is not None:
                tokens.append(rec["usage"]["total_tokens"])
            secs.append(rec.get("elapsed_s") or 0)
            case = cases[rec["case_id"]]
            for row, row_u in zip(rec["score"]["instances"], rec["score_uncertain_as_positive"]["instances"]):
                tp += row["outcome"] == "TP"
                unc_tp += row_u["outcome"] == "TP"
                if row["outcome"] not in ("FN", "FP"):
                    continue
                inst = next(i for i in case["instances"] if i["instance_id"] == row["instance_id"])
                fs = [f for f in res["findings"]
                      if f["category"] == inst["category"] and any(overlaps(f, loc, tol) for loc in inst["locations"])]
                what = "/".join(sorted({f["status"] for f in fs})) or "no finding at location"
                causes[(row["outcome"], inst["category"], case["single_or_cross_file"], what)] += 1
                if rec["repeat"] == 0:
                    rows.append((row["instance_id"], inst["category"], case["single_or_cross_file"], row["outcome"], what))
        print(f"## Mode {mode}\n")
        print(f"Runs {len(recs)}; TP {tp} (counting `uncertain` as positive: {unc_tp}); "
              f"median tokens/run {statistics.median(tokens) if tokens else 'n/a'}; "
              f"median seconds/run {statistics.median(secs):.1f}; stop reasons {dict(stops) or 'n/a'}\n")
        print("| Outcome | Category | Single/cross | What the run produced at the location | Count |")
        print("|---|---|---|---|---|")
        for (o, c, s, w), n in sorted(causes.items()):
            print(f"| {o} | {c} | {s} | {w} | {n} |")
        print("\nRepeat 0, per instance:\n")
        print("| Instance | Category | Single/cross | Outcome | Produced |")
        print("|---|---|---|---|---|")
        for r in sorted(rows):
            print("| " + " | ".join(r) + " |")
        print()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
