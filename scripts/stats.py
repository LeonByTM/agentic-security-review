"""Confidence intervals and paired mode comparison for one evaluation output (protocol decision D5).

Read-only: reads `instances.csv` of an evaluation output directory and prints Markdown.

* 95 % Wilson score intervals for recall (TP / vulnerable), precision (TP / reported) and the
  false-positive rate (FP / safe), per mode and category, with the counts next to every percentage.
* Exact McNemar test (two-sided binomial test on the discordant pairs) comparing two modes on the
  same instances; an instance counts as correct when its outcome is TP or TN.

Instance-level only: unmatched scanner findings (FP_including_unmatched in metrics.json) are not
instance rows and are not included here. Failed/blocked runs are excluded, as in the runner.

    python scripts/stats.py evaluation/results/<run>/eval-benchmark-<ts> [--repeat 0] [--out stats.md]
"""

from __future__ import annotations

import argparse
import csv
import math
from collections import defaultdict
from itertools import combinations
from pathlib import Path

Z95 = 1.959963984540054
MODE_ORDER = {"scanner": 0, "llm": 1, "combined": 2}
MODE_LABEL = {"scanner": "A scanners", "llm": "B LLM-only", "combined": "C agent"}


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """95 % Wilson score interval for k successes out of n (None when n == 0)."""
    if n == 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value for discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def fmt(k: int, n: int) -> str:
    ci = wilson(k, n)
    if ci is None:
        return "n/a (0/0)"
    return f"{k / n:.2f} [{ci[0]:.2f}, {ci[1]:.2f}] ({k}/{n})"


def load_rows(out_dir: Path, repeat: int) -> list[dict]:
    with (out_dir / "instances.csv").open(newline="") as fh:
        rows = [r for r in csv.DictReader(fh)]
    return [r for r in rows if int(r["repeat"]) == repeat and r["outcome"] in ("TP", "FP", "TN", "FN")]


def interval_table(rows: list[dict]) -> list[str]:
    counts: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in rows:
        for cat in (r["category"], "ALL"):
            counts[(r["mode"], cat)][r["outcome"]] += 1
    out = ["| Mode | Category | TP | FP | TN | FN | Recall [95 % CI] | Precision [95 % CI] | FP rate [95 % CI] |",
           "|---|---|---|---|---|---|---|---|---|"]
    for (mode, cat) in sorted(counts, key=lambda k: (MODE_ORDER.get(k[0], 9), k[1] == "ALL", k[1])):
        c = counts[(mode, cat)]
        tp, fp, tn, fn = c["TP"], c["FP"], c["TN"], c["FN"]
        out.append(f"| {MODE_LABEL.get(mode, mode)} | {cat} | {tp} | {fp} | {tn} | {fn} | {fmt(tp, tp + fn)} | "
                   f"{fmt(tp, tp + fp)} | {fmt(fp, fp + tn)} |")
    return out


def mcnemar_table(rows: list[dict]) -> list[str]:
    correct: dict[str, dict[str, bool]] = defaultdict(dict)
    for r in rows:
        correct[r["mode"]][r["instance_id"]] = r["outcome"] in ("TP", "TN")
    modes = sorted(correct, key=lambda m: MODE_ORDER.get(m, 9))
    out = ["| Comparison | Instances | Both correct | Only first correct | Only second correct | Both wrong | "
           "Exact McNemar p |", "|---|---|---|---|---|---|---|"]
    for m1, m2 in combinations(modes, 2):
        shared = sorted(set(correct[m1]) & set(correct[m2]))
        both = sum(correct[m1][i] and correct[m2][i] for i in shared)
        only1 = sum(correct[m1][i] and not correct[m2][i] for i in shared)
        only2 = sum(correct[m2][i] and not correct[m1][i] for i in shared)
        neither = len(shared) - both - only1 - only2
        out.append(f"| {MODE_LABEL.get(m1, m1)} vs {MODE_LABEL.get(m2, m2)} | {len(shared)} | {both} | {only1} | "
                   f"{only2} | {neither} | {mcnemar_exact(only1, only2):.3f} |")
    return out


def report(out_dir: Path, repeat: int) -> str:
    rows = load_rows(out_dir, repeat)
    lines = [f"# Statistics for `{out_dir}` (repeat {repeat})", "",
             "95 % Wilson score intervals; counts in brackets. Instance-level only (unmatched scanner findings "
             "are not included). Failed/blocked runs excluded.", ""]
    lines += interval_table(rows)
    lines += ["", "## Paired comparison (correct = TP or TN on the same instance)", ""]
    lines += mcnemar_table(rows)
    lines += ["", "Small n: with 20 instances per category these intervals are wide; differences whose interval "
                  "overlap is large are not evidence of a real difference."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--repeat", type=int, default=0)
    ap.add_argument("--out", type=Path, default=None, help="also write the Markdown to this file")
    args = ap.parse_args(argv)
    text = report(args.out_dir, args.repeat)
    print(text)
    if args.out:
        args.out.write_text(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
