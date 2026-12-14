"""Human-readable Markdown reports generated from actual run data only."""

from __future__ import annotations

from .compare import MODE_LABEL
from .findings import RunResult


def _md(text: str | None) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ").strip()


def render_run_markdown(res: RunResult) -> str:
    s = res.snapshot
    lines = [
        f"# Security review: {MODE_LABEL.get(res.mode, res.mode)}",
        "",
    ]
    if res.illustrative:
        lines += ["> **ILLUSTRATIVE MOCK OUTPUT.** Produced by the mock backend; no model reasoning was performed.", ""]
    lines += [
        f"- Run ID: `{res.run_id}`",
        f"- Status: **{res.status}** — {_md(res.status_detail)}",
        f"- Source: `{s.get('source')}` ref `{s.get('ref')}` commit `{s.get('commit') or 'n/a (not a git checkout)'}`"
        + (" (worktree had uncommitted changes)" if s.get("dirty") else ""),
        f"- Snapshot: `{s.get('snapshot_id')}` content hash `{str(s.get('content_hash'))[:16]}…`, "
        f"{s.get('python_file_count')} Python files, {s.get('skipped_count')} skipped",
        f"- Started {res.started_at}, elapsed {res.elapsed_s:.1f}s",
    ]
    if res.model:
        lines.append(f"- Model: `{res.model.get('provider')}` / `{res.model.get('model')}`")
    u = res.usage
    lines.append(f"- Usage: LLM calls {u.llm_calls}, tool calls {u.tool_calls}, tokens "
                 f"{u.total_tokens if u.total_tokens is not None else 'unknown'}, cost "
                 f"{u.cost_usd if u.cost_usd is not None else 'unknown'} ({u.cost_kind})")
    for sc in res.scanners:
        lines.append(f"- Scanner {sc.tool} [{sc.label}] {sc.version or ''}: "
                     + ("ok" if sc.ok else f"**ERROR** {_md(sc.error)}")
                     + f", {sc.raw_result_count} raw results, {sc.elapsed_s:.1f}s")
    c = res.coverage
    lines.append(f"- Coverage: {c.files_scanned}/{c.files_in_scope} Python files; candidates "
                 f"{c.candidates_investigated} investigated / {c.candidates_total} total, {c.candidates_skipped} skipped"
                 + (f"; stop reasons {c.stop_reasons}" if c.stop_reasons else "")
                 + ("; **context truncated**" if c.context_truncated else ""))
    if res.errors:
        lines += ["", "## Errors", *[f"- {_md(e)}" for e in res.errors]]
    lines += ["", "## Findings", ""]
    if res.finding_count is None:
        lines.append("_Run did not complete; no finding count is reported (this is not 'zero findings')._")
    elif not res.findings:
        lines.append("_No findings reported by this mode._")
    else:
        lines.append("| Status | Category | Severity | Location | Title | Source | Evidence |")
        lines.append("|---|---|---|---|---|---|---|")
        for f in sorted(res.findings, key=lambda f: (f.status.value, f.path, f.start_line)):
            lines.append(f"| {f.status.value} | {f.category.value} | {f.severity.value} | `{f.path}:{f.start_line}` | "
                         f"{_md(f.title)} | {f.source.value}{(' ' + f.rule_id) if f.rule_id else ''} | {f.evidence_status.value} |")
        for f in res.findings:
            if f.status.value in ("confirmed", "uncertain", "dismissed") and (f.rationale or f.evidence):
                lines += ["", f"### {f.id}: {_md(f.title)}",
                          f"`{f.path}:{f.start_line}-{f.end_line}` · {f.category.value} ({f.cwe or '-'}) · "
                          f"{f.status.value} · severity {f.severity.value} · confidence {f.confidence.value}", ""]
                if f.rationale:
                    lines.append(f"**Rationale:** {f.rationale}")
                if f.impact:
                    lines.append(f"\n**Impact:** {f.impact}")
                if f.recommendation:
                    lines.append(f"\n**Recommendation:** {f.recommendation}")
                for ev in f.evidence:
                    lines += ["", f"Evidence `{ev.path}:{ev.start_line}-{ev.end_line}` ({ev.status.value}):",
                              "```python", ev.quote, "```"]
                if f.trace:
                    lines.append("\nInvestigation trace: " + " → ".join(
                        f"{t.tool}({', '.join(f'{k}={v}' for k, v in list(t.arguments.items())[:3])})" for t in f.trace))
                if f.limitations:
                    lines.append(f"\n_Limitations: {f.limitations}_")
    if res.rejected_findings:
        lines += ["", f"## Rejected model output ({len(res.rejected_findings)})", "",
                  *[f"- {_md(str(r.get('error')))}" for r in res.rejected_findings[:20]]]
    return "\n".join(lines) + "\n"


def render_comparison_markdown(comparison: dict, results: dict[str, RunResult]) -> str:
    lines = ["# Three-mode comparison", "",
             f"- Same snapshot for all modes: **{comparison['same_snapshot']}** ({', '.join(comparison['snapshot_ids'])})",
             f"- Same model configuration for B and C: **{comparison['same_model_config']}**",
             f"- Matching rule: {comparison['matching_rule']}",
             f"- {comparison['caveat']}", "",
             "| Mode | Status | Findings | Reported | Elapsed | Illustrative |", "|---|---|---|---|---|---|"]
    for m, s in comparison["summaries"].items():
        fc = "n/a (not completed)" if s["finding_count"] is None else s["finding_count"]
        rc = "n/a" if s["reported_count"] is None else s["reported_count"]
        lines.append(f"| {s['label']} | {s['status']} | {fc} | {rc} | {s['elapsed_s']:.1f}s | {'yes (mock)' if s['illustrative'] else 'no'} |")
    lines += ["", f"Shared reported issues: {comparison['shared_reported_issues']}; unique: "
              + ", ".join(f"{m}={n}" for m, n in comparison["unique_reported_issues"].items()), "",
              "| Category | Location | A | B | C |", "|---|---|---|---|---|"]
    for c in comparison["clusters"]:
        cells = []
        for m in ("scanner", "llm", "combined"):
            es = c["modes"].get(m)
            cells.append(", ".join(sorted({e["status"] for e in es})) if es else "—")
        lines.append(f"| {c['category']} | `{c['path']}:{c['start_line']}` | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"
