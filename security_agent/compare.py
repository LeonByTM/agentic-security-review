"""Cross-mode comparison of findings on one snapshot.

Matching rule (documented in docs/EVALUATION.md): two findings refer to the same issue when
they have the same category and path and their line ranges overlap within LINE_TOLERANCE lines.
Only *reported* findings take part: every scanner finding (mode A), and LLM/agent findings with
status confirmed or uncertain (modes B/C). Dismissed findings are shown but not counted as reported.
A higher number of findings is not evidence of better accuracy.
"""

from __future__ import annotations

from .findings import InvestigationStatus, RunResult

LINE_TOLERANCE = 3
MODE_LABEL = {"scanner": "A · Traditional (Bandit + Semgrep)", "llm": "B · LLM only", "combined": "C · Combined agent"}


def is_reported(f, mode: str) -> bool:
    if mode == "scanner":
        return True
    return f.status in (InvestigationStatus.CONFIRMED, InvestigationStatus.UNCERTAIN, InvestigationStatus.NOT_INVESTIGATED)


def _summary(res: RunResult) -> dict:
    by_status: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    for f in res.findings:
        by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
        by_cat[f.category.value] = by_cat.get(f.category.value, 0) + 1
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
    return {
        "mode": res.mode, "label": MODE_LABEL.get(res.mode, res.mode), "run_id": res.run_id, "status": res.status,
        "status_detail": res.status_detail,
        "finding_count": res.finding_count,  # None for failed/blocked runs (never shown as zero)
        "reported_count": None if res.finding_count is None else sum(1 for f in res.findings if is_reported(f, res.mode)),
        "by_status": by_status, "by_category": by_cat, "by_severity": by_sev,
        "elapsed_s": res.elapsed_s, "coverage": res.coverage.model_dump(),
        "scanners": [{"tool": s.tool, "label": s.label, "version": s.version, "ok": s.ok, "error": s.error}
                     for s in res.scanners],
        "model": res.model, "usage": res.usage.model_dump(), "illustrative": res.illustrative,
        "snapshot_id": res.snapshot.get("snapshot_id"), "commit": res.snapshot.get("commit"),
    }


def compare_runs(results: dict[str, RunResult]) -> dict:
    snapshot_ids = {r.snapshot.get("snapshot_id") for r in results.values()}
    content_hashes = {r.snapshot.get("content_hash") for r in results.values()}
    model_cfgs = {str((r.config.get("provider"), r.config.get("model_name"))) for r in results.values() if r.mode != "scanner"}
    clusters: list[dict] = []
    for mode, res in results.items():
        if res.finding_count is None:
            continue
        for f in res.findings:
            if not is_reported(f, mode) and f.status != InvestigationStatus.DISMISSED:
                continue
            entry = {"id": f.id, "status": f.status.value, "severity": f.severity.value, "title": f.title,
                     "lines": [f.start_line, f.end_line], "reported": is_reported(f, mode),
                     "evidence_status": f.evidence_status.value, "source": f.source.value, "rule_id": f.rule_id}
            placed = False
            for c in clusters:
                if c["category"] == f.category.value and c["path"] == f.path and \
                        f.start_line <= c["end_line"] + LINE_TOLERANCE and c["start_line"] <= f.end_line + LINE_TOLERANCE:
                    c["modes"].setdefault(mode, []).append(entry)
                    c["start_line"] = min(c["start_line"], f.start_line)
                    c["end_line"] = max(c["end_line"], f.end_line)
                    placed = True
                    break
            if not placed:
                clusters.append({"category": f.category.value, "path": f.path, "start_line": f.start_line,
                                 "end_line": f.end_line, "modes": {mode: [entry]}})
    shared, unique = 0, {m: 0 for m in results}
    for c in clusters:
        reporters = [m for m, es in c["modes"].items() if any(e["reported"] for e in es)]
        c["reported_by"] = reporters
        if len(reporters) > 1:
            shared += 1
        elif len(reporters) == 1:
            unique[reporters[0]] += 1
    clusters.sort(key=lambda c: (c["path"], c["start_line"], c["category"]))
    return {
        "same_snapshot": len(snapshot_ids) == 1 and len(content_hashes) == 1,
        "snapshot_ids": sorted(x for x in snapshot_ids if x),
        "same_model_config": len(model_cfgs) <= 1,
        "summaries": {m: _summary(r) for m, r in results.items()},
        "clusters": clusters,
        "shared_reported_issues": shared,
        "unique_reported_issues": unique,
        "matching_rule": f"same category + path, line ranges overlapping within {LINE_TOLERANCE} lines",
        "caveat": "Counts are not accuracy. Use labeled benchmark cases for precision/recall.",
    }
