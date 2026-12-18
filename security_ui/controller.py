"""UI-independent controller for the Security Analysis Dashboard (UI-001/UI-002/UI-003).

The dashboard never re-implements scanning or model logic: every action calls the same
backend functions as the CLI (`security_agent.pipeline`). This module holds the state of one
dashboard session and is unit-tested without Streamlit.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from security_agent.compare import MODE_LABEL, compare_runs
from security_agent.config import Settings
from security_agent.evaluation import aggregate, score_case
from security_agent.findings import Finding, RunResult
from security_agent.github.review import build_pr_review_preview
from security_agent.github.scope import ChangedFileScope
from security_agent.llm import make_backend
from security_agent.patch_verify import PatchVerification, fix_and_verify, scanner_rescan
from security_agent.pipeline import run_mode
from security_agent.remediation import PatchProposal
from security_agent.report import render_comparison_markdown, render_run_markdown
from security_agent.snapshot import Snapshot, snapshot_github, snapshot_local

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_REPO = PROJECT_ROOT / "examples" / "demo_invoice_app"
LABEL_FILES = [PROJECT_ROOT / "evaluation" / "demo_labels.json",
               PROJECT_ROOT / "evaluation" / "development" / "ground_truth.json",
               PROJECT_ROOT / "evaluation" / "benchmark" / "ground_truth.json"]
MODES = ("scanner", "llm", "combined")


def fix_checklist(v: PatchVerification) -> list[tuple[str, str, str]]:
    """(icon, check, result) for each check a proposed fix went through; a check that did not run says so."""
    c = v.checks
    applied = c.get("applies_and_parses")
    rows = [("✅" if applied else "❌" if v.status == "failed" else "➖", "Patch applies to a copy and parses",
             "yes" if applied else "no" if v.status == "failed" else "not checked")]
    scan = c.get("rescan")
    if scan is None:
        rows.append(("➖", "Scanners re-run", "not run"))
    elif scan["still_reported"]:
        rows.append(("❌", "Scanners re-run", "still reported: " + ", ".join(scan["still_reported"])))
    elif scan["new_warnings"]:
        rows.append(("❌", "Scanners re-run", "new warning: " + ", ".join(scan["new_warnings"])))
    elif scan["reported_before"]:
        rows.append(("✅", "Scanners re-run", "the warning is gone and no new one appeared"))
    else:
        rows.append(("➖", "Scanners re-run", "no new warning; they never reported this bug, so this says nothing about it"))
    tests = c.get("repo_tests")
    if tests is None:
        rows.append(("➖", "Existing tests", "none found or not run"))
    else:
        worse = "tests worse" in v.reason
        rows.append(("❌" if worse else "✅", "Existing tests", "worse after the patch" if worse else "not worse"))
    test = c.get("regression_test")
    if test is None:
        rows.append(("➖", "New test for this bug", "not run"))
    else:
        good = test["original_exit"] == 1 and test["patched_exit"] == 0
        rows.append(("✅" if good else "❌", "New test for this bug",
                     "fails before the patch and passes after" if good else "did not show that the patch fixes it"))
    return rows


@dataclass
class DashboardSession:
    settings: Settings
    store: Path = PROJECT_ROOT / ".devstate" / "snapshots"
    out_dir: Path = PROJECT_ROOT / ".devstate" / "dashboard-runs"
    snapshot: Snapshot | None = None
    fetched_at: str | None = None
    results: dict[str, RunResult] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    fixes: dict[tuple[str, str], tuple[PatchProposal, PatchVerification | None]] = field(default_factory=dict)
    extra_labeled: dict[str, tuple[dict, int, str]] = field(default_factory=dict)  # resolved path -> labeled case

    def register_labeled_set(self, folder: str | Path, dataset_dir: Path, neutral_names: dict[str, str]) -> None:
        """Register a folder that holds every case of an evaluation set, copied under neutral names
        (neutral name -> case folder name), so the pinned snapshot can be scored like the evaluation does.
        The labels stay in this process; they are never part of the snapshot the model reads."""
        ds = json.loads((dataset_dir / "ground_truth.json").read_text())
        to_neutral = {folder_name: neutral for neutral, folder_name in neutral_names.items()}
        instances = []
        for case in ds["cases"]:
            neutral = to_neutral.get(Path(case["path"]).name)
            if neutral is None:
                continue
            for inst in case["instances"]:
                inst = dict(inst)
                inst["locations"] = [{**loc, "path": f"{neutral}/{loc['path']}"} for loc in inst["locations"]]
                instances.append(inst)
        merged = {"case_id": ds.get("dataset", dataset_dir.name), "instances": instances}
        self.extra_labeled[str(Path(folder).resolve())] = (
            merged, int(ds.get("matching_tolerance_lines", 5)), ds.get("dataset", dataset_dir.name))

    # ------------------------------------------------------------------ intake
    def pull(self, kind: str, value: str = "", ref: str | None = None, pr: int | None = None) -> Snapshot:
        """kind: demo | local | github | github_pr. Clears previous results (new snapshot)."""
        if kind == "demo":
            snap = snapshot_local(DEMO_REPO, self.store, self.settings.limits)
        elif kind == "local":
            snap = snapshot_local(Path(value).expanduser(), self.store, self.settings.limits)
        elif kind == "github":
            snap = snapshot_github(value, self.store, ref=ref or None, limits=self.settings.limits)
        elif kind == "github_pr":
            if not pr:
                raise ValueError("PR number required")
            snap = snapshot_github(value, self.store, pr_number=int(pr), limits=self.settings.limits)
        else:
            raise ValueError(f"unknown source kind {kind!r}")
        if self.snapshot is None or snap.snapshot_id != self.snapshot.snapshot_id:
            self.results.clear()
            self.errors.clear()
            self.fixes.clear()
        self.snapshot = snap
        self.fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.log.append(f"snapshot {snap.snapshot_id} pinned ({len(snap.python_files)} Python files)")
        return snap

    # ------------------------------------------------------------------ runs
    def run(self, mode: str, progress: Callable[[str], None] | None = None) -> RunResult:
        if self.snapshot is None:
            raise RuntimeError("pull a snapshot first")
        if mode not in MODES:
            raise ValueError(mode)

        def p(msg: str) -> None:
            self.log.append(msg)
            if progress:
                progress(msg)

        try:
            res = run_mode(self.snapshot, mode, self.settings, self.out_dir, progress=p)
        except Exception as exc:  # surfaced as a failed state, never as zero findings
            self.errors[mode] = f"{exc.__class__.__name__}: {exc}"
            self.results.pop(mode, None)
            p(f"[{mode}] crashed: {exc}")
            raise
        self.errors.pop(mode, None)
        self.results[mode] = res
        self.fixes = {k: v for k, v in self.fixes.items() if k[0] != mode}
        return res

    def run_all(self, progress: Callable[[str], None] | None = None) -> dict[str, RunResult]:
        for m in MODES:
            try:
                self.run(m, progress)
            except Exception:
                continue
        return self.results

    # ------------------------------------------------------------------ views
    def mode_card(self, mode: str) -> dict:
        res = self.results.get(mode)
        if mode in self.errors:
            return {"mode": mode, "label": MODE_LABEL[mode], "state": "error", "detail": self.errors[mode]}
        if res is None:
            return {"mode": mode, "label": MODE_LABEL[mode], "state": "not_run"}
        summary = compare_runs({mode: res})["summaries"][mode]
        summary["state"] = res.status
        summary["stale"] = self.snapshot is not None and res.snapshot.get("snapshot_id") != self.snapshot.snapshot_id
        return summary

    def comparison(self) -> dict | None:
        current = self.current_results()
        return compare_runs(current) if current else None

    def current_results(self) -> dict[str, RunResult]:
        if self.snapshot is None:
            return {}
        return {m: r for m, r in self.results.items() if r.snapshot.get("snapshot_id") == self.snapshot.snapshot_id}

    def all_findings(self) -> list[tuple[str, Finding]]:
        """Findings of the current results, one per (mode, id). The id is a hash of source, category, file, line and
        rule, so two findings with the same id are the same issue reported twice: keep one, preferring a confirmed
        one. This only changes what the dashboard shows; stored results and evaluation counts are untouched."""
        kept: dict[tuple[str, str], Finding] = {}
        for m, r in self.current_results().items():
            for f in r.findings:
                old = kept.get((m, f.id))
                if old is None or (f.status.value == "confirmed" and old.status.value != "confirmed"):
                    kept[m, f.id] = f
        return [(m, f) for (m, _), f in kept.items()]

    def scored_as(self) -> dict[tuple[str, str], str]:
        """(mode, finding id) -> 'found' | 'false alarm' for findings that matched a labelled case; empty if unlabelled."""
        out: dict[tuple[str, str], str] = {}
        bench = self.benchmark()
        for m, info in ((bench or {}).get("modes") or {}).items():
            for inst in info.get("instances") or []:
                label = {"TP": "found", "FP": "false alarm"}.get(inst["outcome"])
                if label:
                    for fid in inst["matched_findings"]:
                        out[m, fid] = label
            for fid in info.get("unmatched_positive") or []:
                out.setdefault((m, fid), "false alarm")
        return out

    def findings_rows(self) -> list[dict]:
        rows = []
        scored = self.scored_as()
        labelled = self.labeled_case() is not None
        for m, f in self.all_findings():
            rows.append({"mode": m, "id": f.id, "status": f.status.value,
                         **({"scored as": scored.get((m, f.id), "not scored")} if labelled else {}),
                         "category": f.category.value,
                         "severity": f.severity.value, "confidence": f.confidence.value, "path": f.path,
                         "line": f.start_line, "source": f.source.value, "rule": f.rule_id or "",
                         "evidence": f.evidence_status.value, "title": f.title})
        return rows

    def find(self, mode: str, finding_id: str) -> Finding | None:
        return next((f for m, f in self.all_findings() if m == mode and f.id == finding_id), None)

    # ------------------------------------------------------------------ fixes
    def fix(self, mode: str, finding_id: str) -> tuple[PatchProposal, PatchVerification | None]:
        """Propose a patch for a finding and check it on copies. The repository itself is never changed."""
        f = self.find(mode, finding_id)
        if f is None:
            raise ValueError("unknown finding")
        out = fix_and_verify(f, self.snapshot.root, make_backend(self.settings),
                             scanner_check=scanner_rescan(self.settings))
        self.fixes[mode, finding_id] = out
        self.log.append(f"fix for {finding_id}: {out[1].status if out[1] else out[0].status}")
        return out

    # ------------------------------------------------------------------ benchmark
    def labeled_case(self) -> tuple[dict, int, str] | None:
        """Return (case, tolerance, dataset_name) if the pinned snapshot is a labeled case."""
        if self.snapshot is None or self.snapshot.source_kind != "local":
            return None
        src = Path(self.snapshot.source).resolve()
        if str(src) in self.extra_labeled:
            return self.extra_labeled[str(src)]
        for lf in LABEL_FILES:
            if not lf.is_file():
                continue
            ds = json.loads(lf.read_text())
            for case in ds.get("cases", []):
                if (lf.parent / case["path"]).resolve() == src:
                    return case, int(ds.get("matching_tolerance_lines", 5)), ds.get("dataset", lf.stem)
        return None

    def benchmark(self) -> dict | None:
        """Measured metrics for labeled snapshots only; None for ordinary repositories."""
        lc = self.labeled_case()
        if lc is None:
            return None
        case, tol, dataset = lc
        out = {"dataset": dataset, "case_id": case["case_id"], "modes": {}}
        for m, res in self.current_results().items():
            if res.status in ("failed", "blocked"):
                out["modes"][m] = {"status": res.status, "metrics": None}
                continue
            score = score_case(case, res, tol)
            out["modes"][m] = {"status": res.status, "illustrative": res.illustrative, "elapsed_s": res.elapsed_s,
                               "metrics": aggregate([score]), "instances": score["instances"],
                               "unmatched_positive": score["unmatched_positive"], "abstentions": score["abstentions"]}
        return out

    # ------------------------------------------------------------------ export
    def export_json(self) -> str:
        return json.dumps({
            "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "snapshot": self.snapshot.public_dict() if self.snapshot else None,
            "results": {m: json.loads(r.model_dump_json()) for m, r in self.current_results().items()},
            "comparison": self.comparison(), "benchmark": self.benchmark(),
        }, indent=2, default=str)

    def export_markdown(self) -> str:
        cur = self.current_results()
        if not cur:
            return "# No results\n"
        parts = [render_comparison_markdown(compare_runs(cur), cur)]
        parts += [render_run_markdown(r) for r in cur.values()]
        return "\n\n---\n\n".join(parts)

    def export_csv(self) -> str:
        buf = io.StringIO()
        rows = self.findings_rows()
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()) if rows else ["mode"])
        w.writeheader()
        w.writerows(rows)
        return buf.getvalue()

    def pr_preview(self, mode: str = "combined") -> dict | None:
        res = self.current_results().get(mode)
        if res is None or self.snapshot is None:
            return None
        # SEC-014 strict preview: only confirmed findings with validated evidence; inline positions only on PR diff
        # lines of a verified head commit; never published (blocking_reasons explain why not publishable).
        return build_pr_review_preview(res, ChangedFileScope.from_snapshot(self.snapshot),
                                       getattr(self.snapshot, "head_sha", None) or self.snapshot.commit)


# ---------------------------------------------------------------------- evaluation metrics view (UI-003)
#
# Reads the output directory written by `python -m security_agent.evaluation DATASET --out ROOT`
# (ROOT/eval-<dataset>-<stamp>/{metrics.json, records.json, instances.csv, report.md, runs/...}).
# Nothing is recomputed here: precision/recall/F1 come from `metrics.json` as produced by
# `security_agent.evaluation.aggregate`. Only the derived FP rate (FP / (FP + TN) over labeled safe
# instances) is computed for display. The evaluation runner only scores labeled datasets, so every
# number shown is for labeled cases; directories without a valid `metrics.json` are refused.

EVAL_SEARCH_ROOTS = [PROJECT_ROOT / "evaluation" / "results", PROJECT_ROOT / ".devstate" / "eval"]
EVAL_MODE_ORDER = {"scanner": 0, "llm": 1, "combined": 2}


class EvaluationOutputError(ValueError):
    """The directory is not a readable evaluation output (no metrics are shown)."""


def find_evaluation_dirs(roots: list[Path] | None = None, max_depth: int = 3) -> list[Path]:
    """Evaluation output directories (containing metrics.json) under the given roots, newest first."""
    found: set[Path] = set()
    for root in roots if roots is not None else EVAL_SEARCH_ROOTS:
        root = Path(root)
        if not root.is_dir():
            continue
        for depth in range(max_depth + 1):
            for mf in root.glob("/".join(["*"] * depth + ["metrics.json"])):
                if mf.is_file():
                    found.add(mf.parent.resolve())
    return sorted(found, key=lambda p: (p / "metrics.json").stat().st_mtime, reverse=True)


def _fp_rate(fp: int, tn: int) -> float | None:
    return None if fp + tn == 0 else fp / (fp + tn)


def _prompt_versions(out_dir: Path, summary: dict, limit: int = 500) -> list[str]:
    """Prompt versions recorded in the per-run result.json files (metrics.json does not store it)."""
    versions = set()
    if summary.get("config", {}).get("prompt_version"):
        versions.add(str(summary["config"]["prompt_version"]))
    runs = out_dir / "runs"
    if runs.is_dir():
        for i, rf in enumerate(runs.glob("*/*/result.json")):
            if i >= limit:
                break
            try:
                data = json.loads(rf.read_text())
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict) or data.get("mode") == "scanner":
                continue  # mode A uses no prompt
            cfg = data.get("config") or {}
            if cfg.get("prompt_version"):
                versions.add(str(cfg["prompt_version"]))
    return sorted(versions)


def load_evaluation_output(path: str | Path) -> dict:
    """Load one evaluation output directory into a display model for the metrics view.

    Raises EvaluationOutputError when the directory has no valid metrics.json."""
    out_dir = Path(path).expanduser()
    mf = out_dir / "metrics.json"
    if not mf.is_file():
        raise EvaluationOutputError(f"no metrics.json in {out_dir} (expected an output directory of "
                                    "`python -m security_agent.evaluation ... --out DIR`)")
    try:
        summary = json.loads(mf.read_text())
    except ValueError as exc:
        raise EvaluationOutputError(f"metrics.json is not valid JSON: {exc}") from exc
    if not isinstance(summary, dict) or not isinstance(summary.get("modes"), dict) or "dataset" not in summary \
            or not all(isinstance(v, dict) for v in summary["modes"].values()):
        raise EvaluationOutputError("metrics.json does not look like evaluation output (missing dataset/modes)")
    records: dict = {}
    rf = out_dir / "records.json"
    if rf.is_file():
        try:
            records = json.loads(rf.read_text())
        except ValueError:
            records = {}
    if not isinstance(records, dict):
        records = {}
    records = {m: [r for r in recs if isinstance(r, dict)] for m, recs in records.items() if isinstance(recs, list)}
    try:
        return _evaluation_view(out_dir, summary, records)
    except (AttributeError, TypeError, ValueError, KeyError) as exc:
        # Hand-edited or truncated output: a clear error in the view instead of a traceback.
        raise EvaluationOutputError(f"evaluation output in {out_dir} has an unexpected shape "
                                    f"({exc.__class__.__name__}: {str(exc)[:200]})") from exc


def _evaluation_view(out_dir: Path, summary: dict, records: dict) -> dict:
    cfg = summary.get("config") or {}
    provider = cfg.get("provider", "unknown")
    modes = sorted(summary["modes"], key=lambda m: EVAL_MODE_ORDER.get(m, 9))
    illustrative_modes = [m for m in modes if summary["modes"][m].get("illustrative")]
    if provider == "mock":
        illustrative_modes = sorted(set(illustrative_modes) | {m for m in modes if m != "scanner"},
                                    key=lambda m: EVAL_MODE_ORDER.get(m, 9))
    repeats = max((len(summary["modes"][m].get("metrics_per_repeat") or []) for m in modes), default=0)
    for recs in records.values():
        repeats = max([repeats] + [int(r.get("repeat", 0)) + 1 for r in recs])
    cases = sorted({str(r.get("case_id")) for recs in records.values() for r in recs})
    scored_cases = sorted({str(r.get("case_id")) for recs in records.values() for r in recs
                           if r.get("score") is not None})

    mode_rows, category_rows = [], []
    for m in modes:
        s = summary["modes"][m]
        reps = s.get("metrics_per_repeat") or []
        mode_rows.append({
            "mode": m, "label": MODE_LABEL.get(m, m), "illustrative": m in illustrative_modes,
            "runs_total": s.get("runs_total"), "runs_scored": s.get("runs_scored"),
            "runs_failed_or_blocked": s.get("runs_failed_or_blocked"), "runs_partial": s.get("runs_partial"),
            "abstentions": s.get("abstentions"), "evidence_valid": s.get("evidence_valid"),
            "evidence_total": s.get("evidence_total"), "elapsed_s_total": s.get("elapsed_s_total"),
            "tokens_total": s.get("tokens_total"), "f1_mean": s.get("f1_mean"), "f1_stdev": s.get("f1_stdev"),
            "repeats_scored": len(reps),
        })
        for rep_idx, rep in enumerate(reps):
            for cat, c in sorted(rep.items(), key=lambda kv: (kv[0] == "ALL", kv[0])):
                fp_all = c.get("FP_including_unmatched", c.get("FP", 0) + c.get("unmatched_positive", 0))
                category_rows.append({
                    "mode": m, "repeat": rep_idx, "category": cat, "n": c.get("n_instances"),
                    "TP": c.get("TP"), "FP": c.get("FP"), "unmatched_FP": c.get("unmatched_positive"),
                    "TN": c.get("TN"), "FN": c.get("FN"), "precision": c.get("precision"),
                    "recall": c.get("recall"), "f1": c.get("f1"), "fp_rate": _fp_rate(c.get("FP", 0), c.get("TN", 0)),
                    "FP_including_unmatched": fp_all, "illustrative": m in illustrative_modes,
                })
    failed_runs = [{"mode": m, "case_id": r.get("case_id"), "repeat": r.get("repeat"), "status": r.get("status"),
                    "run_id": r.get("run_id")}
                   for m, recs in records.items() for r in recs if r.get("score") is None]
    report = out_dir / "report.md"
    return {
        "dir": str(out_dir), "dataset": summary.get("dataset"), "dataset_file": summary.get("dataset_file"),
        "run_at": summary.get("run_at"), "provider": provider, "model": cfg.get("model_name") or "unknown",
        "endpoint_host": cfg.get("base_url_host"), "temperature": cfg.get("temperature"),
        "prompt_versions": _prompt_versions(out_dir, summary), "repeats": repeats, "modes": modes,
        "held_out": summary.get("dataset") == "benchmark",
        "illustrative": bool(illustrative_modes), "illustrative_modes": illustrative_modes,
        "cases": cases, "scored_cases": scored_cases, "mode_rows": mode_rows, "category_rows": category_rows,
        "failed_runs": failed_runs,
        "instances_csv": str(out_dir / "instances.csv") if (out_dir / "instances.csv").is_file() else None,
        "report_md": report.read_text() if report.is_file() else None,
    }


def metrics_table(view: dict, repeat: int = 0, include_all: bool = True) -> list[dict]:
    """Per-mode, per-category rows of one repeat (the first by default), ready for a table."""
    return [r for r in view["category_rows"] if r["repeat"] == repeat and (include_all or r["category"] != "ALL")]


# The saved evaluation runs behind the slides' "Bugs found on each test set" table (first run of each).
SLIDE_SETS = [
    ("My benchmark", "benchmark-primary-stock/eval-benchmark-20261214T102400Z"),
    ("PyGoat, patterns", "external-pygoat/eval-external-pygoat-20261214T174535Z"),
    ("PyGoat, access control", "external-pygoat-logic/eval-external-pygoat-logic-20261214T182941Z"),
    ("Context pairs", "context-dependent/eval-context-dependent-20261214T185553Z"),
]
_MODE_COLS = (("scanner", "A · Scanners"), ("llm", "B · LLM alone"), ("combined", "C · Agent"))


def slide_summary(results_dir: Path | None = None) -> tuple[list[dict], list[dict]]:
    """(bugs_found_rows, false_alarm_rows) read from saved evaluation outputs; nothing is recomputed or re-run.
    Bugs found = true positives of the real bugs; false alarms = false positives on the safe cases (first run)."""
    root = Path(results_dir) if results_dir else PROJECT_ROOT / "evaluation" / "results"
    found_rows, fa_rows = [], []
    for label, rel in SLIDE_SETS:
        out = load_evaluation_output(str(root / rel))
        by_mode = {r["mode"]: r for r in metrics_table(out) if r["category"] == "ALL" and r["repeat"] == 0}
        any_row = next(iter(by_mode.values()))
        bugs, safe = any_row["TP"] + any_row["FN"], any_row["FP"] + any_row["TN"]
        found_rows.append({"Test set": label, "Real bugs": bugs,
                           **{name: (f"{by_mode[m]['TP']} of {bugs}" if m in by_mode else "–") for m, name in _MODE_COLS}})
        fa_rows.append({"Test set": label, "Safe cases": safe,
                        **{name: (f"{by_mode[m]['FP']} of {safe}" if m in by_mode else "–") for m, name in _MODE_COLS}})
    return found_rows, fa_rows


def bug_counts(bench: dict | None, mode: str) -> dict | None:
    """Plain counts for one mode from sess.benchmark(): real bugs found of N, false alarms on M safe cases."""
    m = ((bench or {}).get("modes") or {}).get(mode)
    if not m or not m.get("metrics"):
        return None
    a = m["metrics"]["ALL"]
    return {"found": a["TP"], "bugs": a["TP"] + a["FN"], "false_alarms": a["FP"], "safe": a["FP"] + a["TN"]}
