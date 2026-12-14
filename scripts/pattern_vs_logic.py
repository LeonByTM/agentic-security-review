"""Side-by-side comparison: logic bugs (primary benchmark) vs pattern bugs (external PyGoat set).

Usage: python scripts/pattern_vs_logic.py <logic-run-dir> <pattern-run-dir> [<pygoat-logic-run-dir>] [<context-run-dir>]
       [--out <file.md>]

Reads each run's records.json (the evaluation runner's per-case scores; uncertain findings count as negative, as in
the primary protocol) and reports per mode: TP/FP/TN/FN, precision, recall, F1 for repeat 0 with Wilson 95 %
intervals for recall and precision, plus mean ± SD F1 over all repeats. No model calls.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stats import wilson  # noqa: E402

MODES = (("scanner", "A scanners"), ("llm", "B LLM only"), ("combined", "C agent"))


def counts(records: list[dict], repeat: int) -> dict:
    c = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "failed": 0, "tokens": 0}
    for r in records:
        if r["repeat"] != repeat:
            continue
        if r.get("score") is None:
            c["failed"] += 1
            continue
        c["tokens"] += (r.get("usage") or {}).get("total_tokens") or 0
        for inst in r["score"]["instances"]:
            c[inst["outcome"]] += 1
    return c


def f1(c: dict) -> float | None:
    p_den, r_den = c["TP"] + c["FP"], c["TP"] + c["FN"]
    if not p_den or not r_den or not c["TP"]:
        return 0.0 if r_den else None
    p, r = c["TP"] / p_den, c["TP"] / r_den
    return 2 * p * r / (p + r)


def _ratio(k: int, n: int) -> str:
    if not n:
        return "–"
    lo, hi = wilson(k, n)
    return f"{k / n:.2f} [{lo:.2f}–{hi:.2f}]"


def rows_for(run_dir: Path) -> list[str]:
    recs = json.loads((run_dir / "records.json").read_text())
    out = []
    for mode, label in MODES:
        if mode not in recs:
            continue
        c = counts(recs[mode], 0)
        reps = sorted({r["repeat"] for r in recs[mode]})
        f1s = [v for v in (f1(counts(recs[mode], k)) for k in reps) if v is not None]
        f1_txt = f"{f1s[0]:.2f}" if len(f1s) == 1 else (
            f"{statistics.mean(f1s):.2f} ± {statistics.stdev(f1s):.2f}" if f1s else "–")
        v = f1(c)
        out.append(f"| {label} | {c['TP']} | {c['FP']} | {c['TN']} | {c['FN']} | "
                   f"{_ratio(c['TP'], c['TP'] + c['FP'])} | {_ratio(c['TP'], c['TP'] + c['FN'])} | "
                   f"{'–' if v is None else f'{v:.2f}'} | {f1_txt} | {c['tokens'] or '–'} |")
    return out


HEADER = ["| mode | TP | FP | TN | FN | precision [95 % CI] | recall [95 % CI] | F1 (repeat 0) | F1 mean ± SD (repeats) "
          "| tokens (repeat 0) |", "|---|---|---|---|---|---|---|---|---|---|"]


def report(logic: Path, pattern: Path, pygoat_logic: Path | None = None, context: Path | None = None) -> str:
    extra = [] if pygoat_logic is None else [
        "## Logic bugs from PyGoat (access control, external code)", "",
        f"Run `{pygoat_logic}`: client-controlled admin cookie/header/role and missing object-level authorization "
        "in three PyGoat apps plus safe look-alikes; secondary evaluation added after the freeze.", "",
        *HEADER, *rows_for(pygoat_logic), ""]
    if context is not None:
        extra += ["## Context-dependent findings (same call, dangerous vs harmless)", "",
                  f"Run `{context}`: 5 authored pairs (random, MD5, SHA-1, pickle, logging); the harmless variants are "
                  "scanner false alarms by construction; secondary evaluation added after the freeze.", "",
                  *HEADER, *rows_for(context), ""]
    return "\n".join([
        "# Pattern bugs vs logic bugs", "",
        f"- Logic bugs: primary benchmark (`{logic}`): missing object authorization and path traversal, often "
        "cross-file; frozen protocol D-013.",
        f"- Pattern bugs: external PyGoat set (`{pattern}`): eval, shell=True, f-string SQL, pickle, MD5/SHA-1, "
        "SSRF, path join; secondary evaluation added after the freeze.",
        "- Counts are per labelled instance (vulnerable → TP/FN, safe look-alike → FP/TN), repeat 0; uncertain "
        "findings count as negative. Intervals: Wilson 95 %. Small n: read the intervals, not just the point values.",
        "", "## Logic bugs (primary benchmark)", "", *HEADER, *rows_for(logic),
        "", "## Pattern bugs (PyGoat + safe look-alikes)", "", *HEADER, *rows_for(pattern), "", *extra])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("logic_run")
    ap.add_argument("pattern_run")
    ap.add_argument("pygoat_logic_run", nargs="?")
    ap.add_argument("context_run", nargs="?")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    text = report(Path(a.logic_run), Path(a.pattern_run), Path(a.pygoat_logic_run) if a.pygoat_logic_run else None,
                  Path(a.context_run) if a.context_run else None)
    if a.out:
        Path(a.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
