"""Three-mode experiment runner and metrics (EVAL-003 / EVAL-004).

Usage:
    python -m security_agent.evaluation evaluation/development/ground_truth.json --modes scanner
    python -m security_agent.evaluation evaluation/development/ground_truth.json --modes scanner,llm,combined --repeats 3

Protocol (predeclared; see docs/EVALUATION.md):
  * Each case directory is snapshotted on its own, so labels (stored outside the case
    directories) are never part of the reviewed context.
  * All requested modes run on the SAME snapshot of a case.
  * A finding is *positive* when:   mode A -> any scanner finding;
                                    modes B/C -> status == confirmed.
    `uncertain` counts as an abstention (reported separately; negative for primary metrics).
    A secondary metric treats uncertain as positive.
  * A positive finding is matched to a labeled instance of the same category whose location
    it overlaps (exact overlap preferred, else within `matching_tolerance_lines`).
      vulnerable instance + matched positive -> TP;  no matched positive -> FN
      safe instance + matched positive       -> FP;  none               -> TN
    Positives of a labeled category that match no instance -> `unmatched_positive`, counted as FP.
    Findings of categories not labeled in the case are ignored for metrics and listed as extra.
  * Failed / blocked runs are excluded from the denominator and reported as failures
    (never as negatives). Partial runs are included and flagged.
  * TN and accuracy refer to labeled instances (case-level), not all lines of code.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

from .config import Settings
from .findings import InvestigationStatus, RunResult
from .pipeline import run_mode
from .prompts import PROMPT_VERSION
from .snapshot import snapshot_local

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def safe_div(a: float, b: float) -> float | None:
    return None if b == 0 else a / b


def prf(tp: int, fp: int, fn: int) -> dict:
    p = safe_div(tp, tp + fp)
    r = safe_div(tp, tp + fn)
    f1 = None if p is None or r is None or (p + r) == 0 else 2 * p * r / (p + r)
    return {"precision": p, "recall": r, "f1": f1}


def is_positive(f, mode: str, uncertain_as_positive: bool = False) -> bool:
    if mode == "scanner":
        return True
    if f.status == InvestigationStatus.CONFIRMED:
        return True
    return uncertain_as_positive and f.status == InvestigationStatus.UNCERTAIN


def _overlap(f, loc, tol: int) -> int:
    """2 = exact overlap, 1 = within tolerance, 0 = no match."""
    if f.path != loc["path"]:
        return 0
    if f.start_line <= loc["end_line"] and loc["start_line"] <= f.end_line:
        return 2
    if f.start_line <= loc["end_line"] + tol and loc["start_line"] <= f.end_line + tol:
        return 1
    return 0


def score_case(case: dict, result: RunResult, tol: int, uncertain_as_positive: bool = False) -> dict:
    instances = case["instances"]
    labeled_cats = {i["category"] for i in instances}
    matched: dict[str, list[str]] = {i["instance_id"]: [] for i in instances}
    unmatched, extra, abstentions = [], [], 0
    unmatched_cat: dict[str, str] = {}
    for f in result.findings:
        if f.category.value not in labeled_cats:
            if is_positive(f, result.mode, uncertain_as_positive):
                extra.append(f.id)
            continue
        if result.mode != "scanner" and f.status == InvestigationStatus.UNCERTAIN:
            abstentions += 1
        if not is_positive(f, result.mode, uncertain_as_positive):
            continue
        best, best_score = None, 0
        for inst in instances:
            if inst["category"] != f.category.value:
                continue
            score = max(_overlap(f, loc, tol) for loc in inst["locations"])
            if score > best_score:
                best, best_score = inst, score
        if best is None:
            unmatched.append(f.id)
            unmatched_cat[f.id] = f.category.value
        else:
            matched[best["instance_id"]].append(f.id)
    rows = []
    for inst in instances:
        hit = bool(matched[inst["instance_id"]])
        outcome = ("TP" if hit else "FN") if inst["vulnerable"] else ("FP" if hit else "TN")
        rows.append({"instance_id": inst["instance_id"], "category": inst["category"],
                     "vulnerable": inst["vulnerable"], "outcome": outcome,
                     "matched_findings": matched[inst["instance_id"]]})
    evid = [f for f in result.findings if f.category.value in labeled_cats and is_positive(f, result.mode)]
    return {"case_id": case["case_id"], "instances": rows, "unmatched_positive": unmatched,
            "unmatched_categories": unmatched_cat, "extra_findings": extra,
            "abstentions": abstentions,
            "evidence_valid": sum(1 for f in evid if f.evidence_status.value == "valid"), "evidence_total": len(evid)}


def aggregate(case_scores: list[dict]) -> dict:
    per_cat: dict[str, dict] = {}
    for cs in case_scores:
        for row in cs["instances"]:
            c = per_cat.setdefault(row["category"], {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "unmatched_positive": 0})
            c[row["outcome"]] += 1
        for fid in cs["unmatched_positive"]:
            # attribute an unmatched positive to the finding's own category (older score files: first label)
            cat = cs.get("unmatched_categories", {}).get(fid) or (
                cs["instances"][0]["category"] if cs["instances"] else "unknown")
            per_cat.setdefault(cat, {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "unmatched_positive": 0})
            per_cat[cat]["unmatched_positive"] += 1
    total = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "unmatched_positive": 0}
    for c in per_cat.values():
        for k in total:
            total[k] += c[k]
    out = {}
    for name, c in list(per_cat.items()) + [("ALL", total)]:
        fp_all = c["FP"] + c["unmatched_positive"]
        out[name] = {**c, "FP_including_unmatched": fp_all, **prf(c["TP"], fp_all, c["FN"]),
                     "n_instances": c["TP"] + c["FP"] + c["TN"] + c["FN"]}
    return out


def run_evaluation(dataset_path: Path, modes: list[str], settings: Settings, out_root: Path,
                   repeats: int = 1, progress=print, store: Path | None = None) -> dict:
    ds = json.loads(dataset_path.read_text())
    tol = int(ds.get("matching_tolerance_lines", 5))
    base = dataset_path.parent
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = out_root / f"eval-{ds.get('dataset', 'dataset')}-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    store = store or (PROJECT_ROOT / ".devstate" / "snapshots")
    records = {m: [] for m in modes}
    for case in ds["cases"]:
        case_dir = (base / case["path"]).resolve()
        snap = snapshot_local(case_dir, store, settings.limits)
        progress(f"case {case['case_id']}: snapshot {snap.snapshot_id}")
        for m in modes:
            for rep in range(repeats if m != "scanner" else 1):
                res = run_mode(snap, m, settings, out_dir / "runs" / case["case_id"])
                rec = {"case_id": case["case_id"], "mode": m, "repeat": rep, "run_id": res.run_id,
                       "status": res.status, "elapsed_s": res.elapsed_s, "snapshot_id": snap.snapshot_id,
                       "illustrative": res.illustrative, "usage": res.usage.model_dump()}
                if res.status in ("failed", "blocked"):
                    rec["score"] = None
                else:
                    rec["score"] = score_case(case, res, tol)
                    rec["score_uncertain_as_positive"] = score_case(case, res, tol, uncertain_as_positive=True)
                records[m].append(rec)
                progress(f"  [{m} #{rep}] {res.status}")
    summary = {"dataset": ds.get("dataset"), "dataset_file": str(dataset_path), "run_at": stamp,
               "config": {**settings.public_dict(), "prompt_version": PROMPT_VERSION}, "modes": {}, "protocol": __doc__}
    for m, recs in records.items():
        ok = [r for r in recs if r["score"] is not None]
        by_rep: dict[int, list] = {}
        for r in ok:
            by_rep.setdefault(r["repeat"], []).append(r["score"])
        rep_metrics = [aggregate(scores) for _, scores in sorted(by_rep.items())]
        f1s = [rm["ALL"]["f1"] for rm in rep_metrics if rm.get("ALL", {}).get("f1") is not None]
        summary["modes"][m] = {
            "runs_total": len(recs), "runs_scored": len(ok),
            "runs_failed_or_blocked": len(recs) - len(ok),
            "runs_partial": sum(1 for r in recs if r["status"] == "partial"),
            "illustrative": any(r["illustrative"] for r in recs),
            "metrics_per_repeat": rep_metrics,
            "metrics_uncertain_as_positive_first_repeat": aggregate(
                [r["score_uncertain_as_positive"] for r in ok if r["repeat"] == 0]) if ok else None,
            "f1_mean": statistics.mean(f1s) if f1s else None,
            "f1_stdev": statistics.stdev(f1s) if len(f1s) > 1 else None,
            "abstentions": sum(r["score"]["abstentions"] for r in ok),
            "evidence_valid": sum(r["score"]["evidence_valid"] for r in ok),
            "evidence_total": sum(r["score"]["evidence_total"] for r in ok),
            "elapsed_s_total": round(sum(r["elapsed_s"] for r in recs), 2),
            "tokens_total": sum((r["usage"].get("total_tokens") or 0) for r in recs) or None,
        }
    (out_dir / "records.json").write_text(json.dumps(records, indent=2))
    (out_dir / "metrics.json").write_text(json.dumps(summary, indent=2, default=str))
    with (out_dir / "instances.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["mode", "repeat", "case_id", "instance_id", "category", "vulnerable", "outcome", "run_status"])
        for m, recs in records.items():
            for r in recs:
                if r["score"] is None:
                    w.writerow([m, r["repeat"], r["case_id"], "", "", "", "RUN_" + r["status"].upper(), r["status"]])
                    continue
                for row in r["score"]["instances"]:
                    w.writerow([m, r["repeat"], r["case_id"], row["instance_id"], row["category"], row["vulnerable"],
                                row["outcome"], r["status"]])
    (out_dir / "report.md").write_text(render_metrics_markdown(summary))
    summary["output_dir"] = str(out_dir)
    return summary


def _fmt(x) -> str:
    return "n/a" if x is None else (f"{x:.2f}" if isinstance(x, float) else str(x))


def render_metrics_markdown(summary: dict) -> str:
    lines = [f"# Evaluation results — dataset `{summary['dataset']}`", "",
             f"Run at {summary['run_at']} UTC. Provider `{summary['config']['provider']}`, model "
             f"`{summary['config']['model_name']}`.", ""]
    if summary["dataset"] != "benchmark":
        lines += ["> Development/demo data — not a held-out benchmark. Do not report as final results.", ""]
    for m, s in summary["modes"].items():
        lines += [f"## Mode {m}" + (" (MOCK — illustrative, not a model result)" if s["illustrative"] else ""), "",
                  f"Runs scored {s['runs_scored']}/{s['runs_total']} (failed/blocked {s['runs_failed_or_blocked']}, "
                  f"partial {s['runs_partial']}); abstentions {s['abstentions']}; evidence valid "
                  f"{s['evidence_valid']}/{s['evidence_total']}; elapsed {s['elapsed_s_total']}s; tokens "
                  f"{_fmt(s['tokens_total'])}", ""]
        if not s["metrics_per_repeat"]:
            lines += ["_No scored runs._", ""]
            continue
        lines += ["| Category | n | TP | FP (+unmatched) | TN | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|---|---|"]
        for cat, c in s["metrics_per_repeat"][0].items():
            lines.append(f"| {cat} | {c['n_instances']} | {c['TP']} | {c['FP']} (+{c['unmatched_positive']}) | {c['TN']} | "
                         f"{c['FN']} | {_fmt(c['precision'])} | {_fmt(c['recall'])} | {_fmt(c['f1'])} |")
        if len(s["metrics_per_repeat"]) > 1:
            lines.append(f"\nF1 over {len(s['metrics_per_repeat'])} repeats: mean {_fmt(s['f1_mean'])}, stdev {_fmt(s['f1_stdev'])}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    from .cli import _load_dotenv

    _load_dotenv()
    p = argparse.ArgumentParser(prog="security_agent.evaluation")
    p.add_argument("dataset", type=Path)
    p.add_argument("--modes", default="scanner")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--provider", choices=["mock", "openai_compatible"])
    p.add_argument("--out", type=Path, default=PROJECT_ROOT / "evaluation" / "results")
    a = p.parse_args(argv)
    modes = [m.strip() for m in a.modes.split(",") if m.strip()]
    settings = Settings.from_env(provider=a.provider)
    summary = run_evaluation(a.dataset, modes, settings, a.out, a.repeats,
                             progress=lambda s: print(s, file=sys.stderr))
    print(render_metrics_markdown(summary))
    print(f"\nwritten to {summary['output_dir']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
