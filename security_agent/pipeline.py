"""Shared backend entry points used by the CLI, the evaluation runner, GitHub review and the dashboard.

    run_mode(snapshot, "scanner" | "llm" | "combined", settings) -> RunResult
    run_comparison(snapshot, settings) -> Comparison   (A, B and C on the SAME snapshot)
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .agent import investigate, run_llm_only, unresolved_finding
from .code_index import CodeIndex
from .config import Settings
from .discovery import candidates_from_scanner, discover_candidates, merge_candidates
from .evidence import validate_finding
from .github.scope import ChangedFileScope, scope_candidates
from .findings import Coverage, Evidence, Finding, InvestigationStatus, RunResult, Usage
from .llm import LLMBackend, LLMError, ModelBlocked, make_backend
from .prompts import PROMPT_VERSION
from .scanners import run_scanners
from .snapshot import Snapshot
from .tools import InvestigationTools

Progress = Callable[[str], None]


_SCAN_CACHE: dict[tuple, tuple] = {}


def scan_cached(snapshot: Snapshot, settings: Settings, raw_dir):
    """Run scanners once per (snapshot, scanner configuration) within this process.

    Modes A and C on the same snapshot therefore use identical scanner output. Returns
    (runs, raw, deduped, reused_flag). Copies are returned so callers can annotate freely."""
    from .scanners import resolve_semgrep_configs

    key = (snapshot.snapshot_id, snapshot.content_hash, str(resolve_semgrep_configs(settings)),
           settings.limits.scanner_timeout_s)
    reused = key in _SCAN_CACHE
    if not reused:
        _SCAN_CACHE[key] = run_scanners(snapshot, settings, raw_dir)
    runs, raw, deduped = _SCAN_CACHE[key]
    return ([r.model_copy(deep=True) for r in runs], [f.model_copy(deep=True) for f in raw],
            [f.model_copy(deep=True) for f in deduped], reused)


def clear_scan_cache() -> None:
    _SCAN_CACHE.clear()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _noop(_: str) -> None:
    pass


def _base_coverage(snapshot: Snapshot) -> Coverage:
    return Coverage(files_in_scope=len(snapshot.python_files), files_skipped=snapshot.skipped[:100])


def _scanner_status(runs) -> tuple[str, str]:
    ok = [r for r in runs if r.ok]
    if not ok:
        return "failed", "all scanners failed: " + "; ".join(f"{r.tool}[{r.label}]: {r.error}" for r in runs)
    if len(ok) < len(runs):
        return "partial", "some scanners failed: " + "; ".join(
            f"{r.tool}[{r.label}]: {r.error}" for r in runs if not r.ok)
    return "completed", "all scanners completed"


def _result(mode, snapshot, settings, started, t0, **kw) -> RunResult:
    run_id = f"{mode}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{snapshot.snapshot_id[:8]}-{uuid.uuid4().hex[:4]}"
    cfg = settings.public_dict()
    cfg["prompt_version"] = PROMPT_VERSION
    return RunResult(run_id=run_id, mode=mode, snapshot=snapshot.public_dict(), started_at=started,
                     finished_at=_now(), elapsed_s=round(time.monotonic() - t0, 3), config=cfg, **kw)


def run_mode(snapshot: Snapshot, mode: str, settings: Settings, out_dir: Path | None = None,
             backend: LLMBackend | None = None, progress: Progress = _noop) -> RunResult:
    started, t0 = _now(), time.monotonic()
    raw_dir = None
    if out_dir is not None:
        raw_dir = Path(out_dir) / f"raw-{mode}-{uuid.uuid4().hex[:6]}"
    if mode == "scanner":
        res = _run_scanner_mode(snapshot, settings, raw_dir, progress, started, t0)
    elif mode in ("llm", "combined"):
        try:
            backend = backend or make_backend(settings)
        except ModelBlocked as exc:
            progress(f"[{mode}] blocked: {exc}")
            return _finish(_result(mode, snapshot, settings, started, t0, status="blocked",
                                   status_detail=f"model use blocked: {exc}", errors=[str(exc)],
                                   coverage=_base_coverage(snapshot)), out_dir)
        except LLMError as exc:
            return _finish(_result(mode, snapshot, settings, started, t0, status="failed",
                                   status_detail=str(exc), errors=[str(exc)], coverage=_base_coverage(snapshot)), out_dir)
        if mode == "llm":
            res = _run_llm_mode(snapshot, settings, backend, progress, started, t0)
        else:
            res = _run_combined_mode(snapshot, settings, backend, raw_dir, progress, started, t0)
    else:
        raise ValueError(f"unknown mode {mode!r}")
    return _finish(res, out_dir)


def _finish(res: RunResult, out_dir: Path | None) -> RunResult:
    if out_dir is not None:
        from .report import render_run_markdown

        d = Path(out_dir) / res.run_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "result.json").write_text(res.model_dump_json(indent=2))
        (d / "report.md").write_text(render_run_markdown(res))
    return res


def _run_scanner_mode(snapshot, settings, raw_dir, progress, started, t0) -> RunResult:
    progress("[A] running Bandit and Semgrep")
    runs, raw, deduped, reused = scan_cached(snapshot, settings, raw_dir)
    status, detail = _scanner_status(runs)
    if reused:
        detail += " (scanner output reused from an earlier run on this snapshot)"
    cov = _base_coverage(snapshot)
    cov.files_scanned = len(snapshot.python_files) if status != "failed" else 0
    files = set(snapshot.files)
    for f in deduped:
        attach_source_evidence(snapshot, f)
        validate_finding(snapshot.path, f, files)
    progress(f"[A] {status}: {len(deduped)} normalized findings ({len(raw)} before dedup)")
    return _result("scanner", snapshot, settings, started, t0, status=status, status_detail=detail, scanners=runs,
                   findings=deduped, coverage=cov, usage=Usage(cost_kind="zero_local", cost_usd=0.0),
                   errors=[f"{r.tool}[{r.label}]: {r.error}" for r in runs if not r.ok])


def attach_source_evidence(snapshot: Snapshot, f: Finding, max_lines: int = 6) -> None:
    """Attach the actual flagged source lines as evidence for a scanner finding."""
    if f.evidence:
        return
    try:
        lines = (snapshot.path / f.path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    if f.start_line > len(lines):
        return
    end = min(f.end_line, f.start_line + max_lines - 1, len(lines))
    quote = "\n".join(lines[f.start_line - 1:end])
    if quote.strip():
        f.evidence = [Evidence(path=f.path, start_line=f.start_line, end_line=end, quote=quote,
                               note="lines flagged by scanner")]


def _cost_kind(backend: LLMBackend, settings: Settings) -> str:
    if getattr(backend, "illustrative", False):
        return "zero_mock"
    return "zero_local" if settings.endpoint_is_free else "unknown"


def _run_llm_mode(snapshot, settings, backend, progress, started, t0) -> RunResult:
    progress("[B] standalone LLM review of fixed source context")
    index = CodeIndex(snapshot)
    usage = Usage(cost_kind=_cost_kind(backend, settings))
    if usage.cost_kind in ("zero_mock", "zero_local"):
        usage.cost_usd = 0.0
    out = run_llm_only(index, backend, settings, usage)
    files = set(snapshot.files)
    findings = [validate_finding(snapshot.path, f, files) for f in out.findings]
    cov = _base_coverage(snapshot)
    cov.files_scanned = len(out.context_files)
    cov.context_files = out.context_files
    cov.context_truncated = out.truncated
    if out.error and not findings:
        status, detail = "failed", out.error
    elif out.truncated or out.rejected:
        status = "partial"
        detail = "; ".join(x for x in [
            "source context truncated (see coverage.context_files)" if out.truncated else "",
            f"{len(out.rejected)} malformed findings rejected" if out.rejected else ""] if x)
    else:
        status, detail = "completed", "fixed context fully included"
    if getattr(backend, "illustrative", False):
        detail += " | MOCK backend: illustrative output, not a model result"
    progress(f"[B] {status}: {len(findings)} findings")
    return _result("llm", snapshot, settings, started, t0, status=status, status_detail=detail, findings=findings,
                   rejected_findings=out.rejected, coverage=cov, usage=usage, model=backend.info(),
                   errors=[out.error] if out.error else [], illustrative=getattr(backend, "illustrative", False))


def _run_combined_mode(snapshot, settings, backend, raw_dir, progress, started, t0) -> RunResult:
    lim = settings.limits
    progress("[C] running scanners")
    runs, raw, scanner_findings, reused = scan_cached(snapshot, settings, raw_dir)
    scan_status, scan_detail = _scanner_status(runs)
    progress("[C] indexing source and discovering candidates")
    index = CodeIndex(snapshot)
    discovered = discover_candidates(index)
    candidates = merge_candidates(candidates_from_scanner(index, scanner_findings), discovered)
    # SEC-013: on a PR snapshot with a verified head SHA, investigate changed lines/files first and leave
    # unrelated candidates out; without a usable PR scope this is a no-op (full analysis).
    pr_scope = ChangedFileScope.from_snapshot(snapshot)
    candidates, out_of_scope = scope_candidates(candidates, pr_scope)
    out_of_scope_ids = {fid for c in out_of_scope for fid in c.scanner_finding_ids}
    selected, skipped = candidates[: lim.max_candidates], candidates[lim.max_candidates:]
    for f in scanner_findings:
        attach_source_evidence(snapshot, f)
    tools = InvestigationTools(index, scanner_findings, lim)
    scanner_by_id = {f.id: f for f in scanner_findings}
    usage = Usage(cost_kind=_cost_kind(backend, settings))
    if usage.cost_kind in ("zero_mock", "zero_local"):
        usage.cost_usd = 0.0
    cov = _base_coverage(snapshot)
    cov.files_scanned = len(snapshot.python_files)
    cov.candidates_total = len(candidates)
    findings: list[Finding] = []
    rejected: list[dict] = []
    errors = [f"{r.tool}[{r.label}]: {r.error}" for r in runs if not r.ok]
    investigated_scanner_ids: set[str] = set()
    llm_failures = 0
    budget_stop = False
    files = set(snapshot.files)
    for i, cand in enumerate(selected, 1):
        remaining_total = lim.max_total_tool_calls - usage.tool_calls
        if remaining_total <= 0 or (usage.total_tokens or 0) >= lim.max_total_tokens:
            budget_stop = True
            skipped = selected[i - 1:] + skipped
            break
        progress(f"[C] investigating {i}/{len(selected)}: {cand.category.value} at {cand.path}:{cand.start_line}")
        outcome = investigate(cand, index, tools, backend, settings, usage, scanner_by_id,
                              tool_budget=min(lim.max_tool_calls_per_candidate, remaining_total))
        reason = outcome.stop_reason.split(":")[0]
        cov.stop_reasons[reason] = cov.stop_reasons.get(reason, 0) + 1
        cov.candidates_investigated += 1
        investigated_scanner_ids |= set(cand.scanner_finding_ids)
        if outcome.rejected:
            rejected.append({"candidate_id": cand.id, **outcome.rejected})
        if outcome.finding is not None:
            findings.append(validate_finding(snapshot.path, outcome.finding, files))
        else:
            if reason == "llm_error":
                llm_failures += 1
                errors.append(f"{cand.id}: {outcome.stop_reason}")
            findings.append(unresolved_finding(outcome, scanner_by_id))
    cov.candidates_skipped = len(skipped)
    # scanner findings never reached by the investigation stay visible as not investigated
    for f in scanner_findings:
        if f.id not in investigated_scanner_ids:
            nf = f.model_copy(deep=True)
            nf.status = InvestigationStatus.NOT_INVESTIGATED
            nf.limitations = ("not investigated (outside PR changed-file scope)" if f.id in out_of_scope_ids
                              else "not investigated (candidate budget)")
            findings.append(nf)
    if selected and llm_failures == cov.candidates_investigated and cov.candidates_investigated > 0:
        status, detail = "failed", "every investigation failed with a model error"
    elif scan_status != "completed" or skipped or budget_stop or llm_failures or rejected:
        status = "partial"
        detail = "; ".join(x for x in [
            scan_detail if scan_status != "completed" else "",
            f"{len(skipped)} candidates not investigated (budget)" if skipped else "",
            f"{llm_failures} model errors" if llm_failures else "",
            f"{len(rejected)} malformed conclusions rejected" if rejected else ""] if x)
    else:
        status, detail = "completed", f"{cov.candidates_investigated} candidates investigated"
    if out_of_scope:
        detail += f"; {len(out_of_scope)} candidates outside PR changed-file scope"
    if reused:
        detail += " (scanner output reused from an earlier run on this snapshot)"
    if getattr(backend, "illustrative", False):
        detail += " | MOCK backend: illustrative output, not a model result"
    progress(f"[C] {status}: {len(findings)} findings")
    return _result("combined", snapshot, settings, started, t0, status=status, status_detail=detail, scanners=runs,
                   findings=findings, rejected_findings=rejected, coverage=cov, usage=usage, model=backend.info(),
                   errors=errors, illustrative=getattr(backend, "illustrative", False))


def run_comparison(snapshot: Snapshot, settings: Settings, out_dir: Path | None = None,
                   backend: LLMBackend | None = None, progress: Progress = _noop,
                   modes: tuple[str, ...] = ("scanner", "llm", "combined")) -> dict:
    from .compare import compare_runs

    results = {m: run_mode(snapshot, m, settings, out_dir, backend=backend, progress=progress) for m in modes}
    comparison = compare_runs(results)
    if out_dir is not None:
        from .report import render_comparison_markdown

        d = Path(out_dir) / f"comparison-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{snapshot.snapshot_id[:8]}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "comparison.json").write_text(json.dumps(comparison, indent=2, default=str))
        (d / "report.md").write_text(render_comparison_markdown(comparison, results))
        comparison["output_dir"] = str(d)
    return {"results": results, "comparison": comparison}
