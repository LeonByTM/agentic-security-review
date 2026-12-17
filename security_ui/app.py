"""Security Analysis Dashboard (Streamlit).

Launch (binds to localhost only):
    streamlit run security_ui/app.py --server.address localhost

All analysis is delegated to security_ui.controller -> security_agent.pipeline (same backend as the CLI).
Untrusted text (source code, model output, scanner messages) is never rendered as HTML.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402  (installed with streamlit)
import streamlit as st  # noqa: E402

from security_agent.cli import _load_dotenv  # noqa: E402
from security_agent.config import Settings  # noqa: E402
from security_agent.snapshot import changed_but_skipped  # noqa: E402
from security_ui.controller import (MODES, DashboardSession, EvaluationOutputError,  # noqa: E402
                                    find_evaluation_dirs, fix_checklist, load_evaluation_output, metrics_table)

STATE_ICON = {"completed": "🟢", "partial": "🟠", "failed": "🔴", "blocked": "⛔", "error": "🔴", "not_run": "⚪"}


def esc(text) -> str:
    """Escape Markdown so untrusted text cannot create links, images or HTML."""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>~])", r"\\\1", str(text or ""))


def source_label(source: str) -> str:
    """A validated GitHub URL is shown as is (escaping it put backslashes into the link); anything else is escaped."""
    ok = re.fullmatch(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", str(source or ""))
    return str(source) if ok else esc(source)


def get_session() -> DashboardSession:
    if "session" not in st.session_state:
        _load_dotenv()
        st.session_state.session = DashboardSession(settings=Settings.from_env())
    return st.session_state.session


def header(sess: DashboardSession) -> None:
    st.title("Security Analysis Dashboard")
    st.caption("Agentic Python Security Review · compare traditional scanning, a standalone LLM and the combined agent "
               "on one pinned snapshot. A higher finding count is not evidence of better accuracy.")
    s = sess.settings
    allowed, reason = s.model_gate()
    if s.provider == "mock":
        st.warning("Model backend: **MOCK**. LLM-only and combined results are illustrative placeholders, not model "
                   "results. Configure a permitted backend in `.env` (see START_HERE.md).", icon="🧪")
    elif not allowed:
        st.error(f"Model calls are blocked: {esc(reason)}", icon="⛔")
    else:
        st.info(f"Model backend: `{s.model_name}` at `{s.endpoint_host}` ({esc(reason)})", icon="🤖")


def source_panel(sess: DashboardSession) -> None:
    st.subheader("1 · Repository")
    kind_label = st.radio("Source", ["Demo repository", "Local folder", "GitHub repository", "GitHub pull request"],
                          horizontal=True)
    kind = {"Demo repository": "demo", "Local folder": "local", "GitHub repository": "github",
            "GitHub pull request": "github_pr"}[kind_label]
    value, ref, pr = "", None, None
    c1, c2 = st.columns([3, 1])
    if kind == "local":
        value = c1.text_input("Authorized local folder", placeholder="/path/to/repository")
    elif kind in ("github", "github_pr"):
        value = c1.text_input("Approved repository URL", placeholder="https://github.com/OWNER/REPO")
        if kind == "github":
            ref = c2.text_input("Branch / tag / commit", value="") or None
        else:
            pr = c2.number_input("PR number", min_value=1, step=1, value=1)
        st.caption("Remote intake only works for repositories listed in `APPROVED_GITHUB_REPOS`. Fetching never runs "
                   "repository hooks or code.")
    else:
        c1.write("Synthetic demo invoice app (`examples/demo_invoice_app`) — labeled, so benchmark metrics are available.")
    if st.button("⬇️ Pull latest code / pin snapshot", type="primary"):
        try:
            with st.spinner("Preparing read-only snapshot…"):
                sess.pull(kind, value, ref, pr)
            st.success("Snapshot pinned.")
        except Exception as exc:
            st.error(f"Intake failed: {esc(exc)}")
    snap = sess.snapshot
    if snap:
        cols = st.columns(4)
        cols[0].metric("Snapshot", snap.snapshot_id)
        cols[1].metric("Commit", (snap.commit or "n/a")[:12])
        cols[2].metric("Python files", len(snap.python_files))
        cols[3].metric("Skipped files", len(snap.skipped))
        st.caption(f"Source: {source_label(snap.source)} · ref {esc(snap.ref)} · fetched {sess.fetched_at} UTC"
                   + (" · ⚠️ worktree had uncommitted changes (snapshot = working tree)" if snap.dirty else "")
                   + (f" · PR scope: {len(snap.changed_files)} changed files" if snap.changed_files else ""))
        left_out = changed_but_skipped(snap)
        if left_out:
            st.warning("Changed in this PR but NOT analysed: "
                       + ", ".join(f"{esc(s['path'])} ({esc(s['reason'])})" for s in left_out[:10]))


def controls(sess: DashboardSession) -> None:
    st.subheader("2 · Run")
    disabled = sess.snapshot is None
    c = st.columns(4)
    actions = []
    if c[0].button("🛡️ Traditional scan (A)", disabled=disabled, width="stretch"):
        actions = ["scanner"]
    if c[1].button("💬 LLM-only review (B)", disabled=disabled, width="stretch"):
        actions = ["llm"]
    if c[2].button("🕵️ Combined AI agent (C)", disabled=disabled, width="stretch"):
        actions = ["combined"]
    if c[3].button("⚖️ Run comparison (A+B+C)", disabled=disabled, width="stretch", type="primary"):
        actions = list(MODES)
    if disabled:
        st.caption("Pin a snapshot first.")
    if actions:
        with st.status(f"Running {', '.join(actions)} on snapshot {sess.snapshot.snapshot_id}…", expanded=True) as status:
            failed = False
            for m in actions:
                try:
                    res = sess.run(m, progress=lambda msg: status.write(esc(msg)))
                    failed = failed or res.status in ("failed", "blocked")
                except Exception as exc:
                    failed = True
                    status.write(f"{m}: crashed — {esc(exc)}")
            status.update(label="Finished with errors — see cards" if failed else "Finished",
                          state="error" if failed else "complete")


def cards(sess: DashboardSession) -> None:
    st.subheader("3 · Results by mode")
    cols = st.columns(3)
    for col, m in zip(cols, MODES):
        card = sess.mode_card(m)
        with col.container(border=True):
            st.markdown(f"**{card['label']}**")
            state = card["state"]
            st.markdown(f"{STATE_ICON.get(state, '⚪')} `{state}`" + ("  · 🧪 MOCK" if card.get("illustrative") else ""))
            if state == "not_run":
                st.caption("Not run on this snapshot.")
                continue
            if state == "error":
                st.error(esc(card["detail"]))
                continue
            if card.get("stale"):
                st.warning("Result belongs to a different snapshot.")
            fc = card["finding_count"]
            st.metric("Findings", "n/a" if fc is None else fc,
                      help="n/a means the run failed or was blocked; it is not zero findings.")
            if card["by_status"]:
                st.caption(" · ".join(f"{k}: {v}" for k, v in sorted(card["by_status"].items())))
            cov = card["coverage"]
            st.caption(f"⏱ {card['elapsed_s']:.1f}s · files {cov['files_scanned']}/{cov['files_in_scope']}"
                       + (f" · candidates {cov['candidates_investigated']}/{cov['candidates_total']}" if m == "combined" else "")
                       + (" · context truncated" if cov.get("context_truncated") else ""))
            for sc in card["scanners"]:
                st.caption(f"{'✅' if sc['ok'] else '❌'} {sc['tool']} [{sc['label']}] {esc(sc['version'] or '')}"
                           + (f" — {esc(sc['error'])}" if sc["error"] else ""))
            if card.get("model"):
                u = card["usage"]
                st.caption(f"model `{esc(card['model'].get('model'))}` · tokens "
                           f"{u['total_tokens'] if u['total_tokens'] is not None else 'unknown'} · cost "
                           f"{u['cost_usd'] if u['cost_usd'] is not None else 'unknown'} ({u['cost_kind']})")
            if state in ("partial", "failed", "blocked"):
                st.caption(f"⚠️ {esc(card['status_detail'])}")


def comparison_view(sess: DashboardSession) -> None:
    comp = sess.comparison()
    if not comp:
        st.info("No results for the pinned snapshot yet.")
        return
    flags = [("same snapshot", comp["same_snapshot"]), ("same model config (B/C)", comp["same_model_config"])]
    st.caption(" · ".join(f"{'✅' if ok else '⚠️'} {name}" for name, ok in flags)
               + f" · shared reported issues: {comp['shared_reported_issues']} · unique: "
               + ", ".join(f"{m}={n}" for m, n in comp["unique_reported_issues"].items()))
    rows = []
    for c in comp["clusters"]:
        row = {"category": c["category"], "location": f"{c['path']}:{c['start_line']}"}
        for m, short in (("scanner", "A"), ("llm", "B"), ("combined", "C")):
            es = c["modes"].get(m)
            row[short] = ", ".join(sorted({e["status"] for e in es})) if es else "—"
            row[f"{short} severity"] = ", ".join(sorted({e["severity"] for e in es})) if es else ""
        rows.append(row)
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.caption(f"Matching rule: {comp['matching_rule']}. {comp['caveat']}")


def findings_view(sess: DashboardSession) -> None:
    rows = sess.findings_rows()
    if not rows:
        st.info("No findings to show (or no completed runs).")
        return
    df = pd.DataFrame(rows)
    f1, f2, f3 = st.columns(3)
    modes = f1.multiselect("Mode", sorted(df["mode"].unique()), default=sorted(df["mode"].unique()))
    statuses = f2.multiselect("Status", sorted(df["status"].unique()), default=sorted(df["status"].unique()))
    cats = f3.multiselect("Category", sorted(df["category"].unique()), default=sorted(df["category"].unique()))
    view = df[df["mode"].isin(modes) & df["status"].isin(statuses) & df["category"].isin(cats)]
    st.dataframe(view, width="stretch", hide_index=True)
    options = [f"{r.mode} · {r.id} · {r.status} · {r.path}:{r.line}" for r in view.itertuples()]
    if not options:
        return
    choice = st.selectbox("Open finding", options)
    mode, fid = choice.split(" · ")[0], choice.split(" · ")[1]
    f = sess.find(mode, fid)
    if f is None:
        return
    with st.container(border=True):
        st.markdown(f"#### {esc(f.title)}")
        st.markdown(f"`{esc(f.path)}:{f.start_line}-{f.end_line}` · **{f.category.value}** ({f.cwe or '–'}) · "
                    f"status **{f.status.value}** · severity {f.severity.value} · confidence {f.confidence.value} · "
                    f"source {f.source.value} {esc(f.rule_id or '')}")
        if f.also_reported_by:
            st.caption("Also reported by: " + esc(", ".join(f.also_reported_by)))
        for label, val in (("Rationale", f.rationale), ("Description", f.description), ("Impact", f.impact),
                           ("Recommended improvement", f.recommendation), ("Limitations / uncertainty", f.limitations)):
            if val:
                st.markdown(f"**{label}:** {esc(val)}")
        if f.related_files:
            st.markdown("**Related files:** " + esc(", ".join(f.related_files)))
        st.markdown(f"**Evidence** (validation: `{f.evidence_status.value}`)")
        if not f.evidence:
            st.caption("No validated source evidence.")
        for ev in f.evidence:
            st.caption(f"{esc(ev.path)}:{ev.start_line}-{ev.end_line} · {ev.status.value}")
            st.code(ev.quote, language="python")
        if f.trace:
            st.markdown("**Investigation trace** (tool calls; no private reasoning)")
            st.dataframe(pd.DataFrame([{"step": t.step, "tool": t.tool, "arguments": json.dumps(t.arguments),
                                        "ok": t.ok, "evidence": ", ".join(t.evidence_refs), "summary": t.summary}
                                       for t in f.trace]), width="stretch", hide_index=True)
        fix_view(sess, mode, f)


def fix_view(sess: DashboardSession, mode: str, f) -> None:
    st.markdown("**Fix**")
    if f.status.value != "confirmed":
        st.caption("Fixes are offered for confirmed findings only (modes B and C).")
        return
    st.caption("Asks the model for a patch, applies it to a copy, re-runs the scanners and tests. Uses model calls; "
               "your repository is not changed.")
    if st.button("🔧 Propose and check a fix", key=f"fix-{mode}-{f.id}"):
        try:
            with st.spinner("Writing and checking a fix… this can take a few minutes"):
                sess.fix(mode, f.id)
        except Exception as exc:
            st.error(f"Fix failed: {esc(exc)}")
    done = sess.fixes.get((mode, f.id))
    if not done:
        return
    proposal, v = done
    if proposal.illustrative:
        st.warning("MOCK model: this fix is a placeholder.", icon="🧪")
    if v is None:
        st.info(f"No patch: {esc(proposal.reason)}")
        return
    if v.status == "verified":
        st.success("Verified: all checks that apply passed. Review it before using it.", icon="✅")
    else:
        st.warning(f"Not verified, do not apply as it is: {esc(v.reason)}", icon="⚠️")
    st.code(proposal.diff, language="diff")
    for icon, name, result in fix_checklist(v):
        st.markdown(f"{icon} **{name}:** {esc(result)}")
    st.caption(esc(v.caveat))


def benchmark_view(sess: DashboardSession) -> None:
    bm = sess.benchmark()
    if bm is None:
        st.info("This snapshot has no ground-truth labels, so precision/recall/F1 are not shown. "
                "Use the findings and coverage instead.")
        return
    st.caption(f"Labeled case `{bm['case_id']}` from dataset `{bm['dataset']}` (development/demo data, not held-out).")
    rows = []
    for m, d in bm["modes"].items():
        if d["metrics"] is None:
            rows.append({"mode": m, "status": d["status"], "note": "run failed/blocked — excluded"})
            continue
        a = d["metrics"]["ALL"]
        rows.append({"mode": m, "status": d["status"], "mock": d.get("illustrative"), "TP": a["TP"], "FP": a["FP_including_unmatched"],
                     "TN": a["TN"], "FN": a["FN"], "precision": a["precision"], "recall": a["recall"], "F1": a["f1"],
                     "abstentions": d["abstentions"], "elapsed_s": d["elapsed_s"]})
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.caption("Positive = any scanner finding (A) or a confirmed finding (B/C); uncertain counts as abstention. "
               "Empty precision/recall means a zero denominator. See docs/EVALUATION.md.")
    for m, d in bm["modes"].items():
        if d.get("instances"):
            with st.expander(f"Per-instance outcomes · {m}"):
                st.dataframe(pd.DataFrame(d["instances"]), width="stretch", hide_index=True)


def _fmt_metric(x) -> str:
    return "n/a" if x is None else (f"{x:.2f}" if isinstance(x, float) else str(x))


def evaluation_metrics_view() -> None:
    """Measured metrics from an evaluation output directory (labeled datasets only; nothing recomputed)."""
    st.caption("Loads the output of `python -m security_agent.evaluation DATASET --modes ... --out DIR` "
               "(the `eval-<dataset>-<timestamp>` folder). Metrics exist only for labeled cases; ordinary "
               "repositories never get precision/recall.")
    found = find_evaluation_dirs()
    c1, c2 = st.columns([3, 1])
    options = ["(enter a path)"] + [str(p) for p in found]
    choice = c1.selectbox("Evaluation output directory", options, key="eval_choice")
    typed = c1.text_input("…or path to an evaluation output directory", key="eval_dir",
                          placeholder="evaluation/results/eval-development-YYYYMMDDTHHMMSSZ")
    if c2.button("📊 Load metrics", key="eval_load"):
        target = typed.strip() or (choice if choice != options[0] else "")
        if not target:
            st.session_state.pop("eval_view", None)
            st.session_state.eval_error = "Choose or enter an evaluation output directory."
        else:
            try:
                st.session_state.eval_view = load_evaluation_output(target)
                st.session_state.pop("eval_error", None)
            except EvaluationOutputError as exc:
                st.session_state.pop("eval_view", None)
                st.session_state.eval_error = str(exc)
    if st.session_state.get("eval_error"):
        st.error(esc(st.session_state.eval_error))
    view = st.session_state.get("eval_view")
    if not view:
        if not found:
            st.info("No evaluation outputs found under `evaluation/results/` or `.devstate/eval/` yet.")
        return
    if view["illustrative"]:
        st.warning(f"**ILLUSTRATIVE (mock)** — modes {', '.join(view['illustrative_modes'])} ran on the mock "
                   "provider. These numbers are placeholders, not model results, and must not be reported.", icon="🧪")
    if not view["held_out"]:
        st.info("Development/demo data — not a held-out benchmark. Do not report as final results.")
    pv = ", ".join(view["prompt_versions"]) or "not recorded"
    st.markdown(f"**Dataset** `{esc(view['dataset'])}` · **provider** `{esc(view['provider'])}` · "
                f"**model** `{esc(view['model'])}` · **prompt version** `{esc(pv)}` · "
                f"**repeats** {view['repeats']} · run at {esc(view['run_at'])} UTC")
    st.caption(f"Labeled cases scored: {len(view['scored_cases'])}/{len(view['cases'])} · "
               f"folder `{esc(view['dir'])}`")
    st.markdown("**Per mode**")
    st.dataframe(pd.DataFrame([{
        "mode": r["label"], "mock": r["illustrative"], "runs scored": f"{r['runs_scored']}/{r['runs_total']}",
        "failed/blocked": r["runs_failed_or_blocked"], "partial": r["runs_partial"],
        "abstentions": r["abstentions"], "evidence valid": f"{r['evidence_valid']}/{r['evidence_total']}",
        "F1 mean": _fmt_metric(r["f1_mean"]), "F1 stdev": _fmt_metric(r["f1_stdev"]),
        "tokens": _fmt_metric(r["tokens_total"]), "time (s)": r["elapsed_s_total"]} for r in view["mode_rows"]]),
        width="stretch", hide_index=True)
    repeat = 0
    if view["repeats"] > 1:
        repeat = int(st.number_input("Repeat", min_value=0, max_value=view["repeats"] - 1, value=0, step=1,
                                     key="eval_repeat"))
    rows = metrics_table(view, repeat)
    st.markdown(f"**Per mode and category** (repeat {repeat})")
    if rows:
        st.dataframe(pd.DataFrame([{
            "mode": r["mode"], "category": r["category"], "n": r["n"], "TP": r["TP"], "FP": r["FP"],
            "unmatched FP": r["unmatched_FP"], "TN": r["TN"], "FN": r["FN"],
            "precision": _fmt_metric(r["precision"]), "recall": _fmt_metric(r["recall"]), "F1": _fmt_metric(r["f1"]),
            "FP rate": _fmt_metric(r["fp_rate"]), "mock": r["illustrative"]} for r in rows]),
            width="stretch", hide_index=True)
    else:
        st.info("No scored runs for this repeat.")
    st.caption("Precision uses FP including unmatched positives; FP rate = FP / (FP + TN) over labeled safe "
               "instances; n/a = zero denominator. Failed/blocked runs are excluded from metrics and listed below. "
               "See docs/EVALUATION.md.")
    if view["failed_runs"]:
        st.markdown("**Failed / blocked runs** (excluded, never counted as negatives)")
        st.dataframe(pd.DataFrame(view["failed_runs"]), width="stretch", hide_index=True)
    if view["report_md"]:
        with st.expander("report.md (as written by the evaluation runner)"):
            st.code(view["report_md"], language="markdown")


def export_view(sess: DashboardSession) -> None:
    if not sess.current_results():
        st.info("Nothing to export yet.")
        return
    c = st.columns(3)
    sid = sess.snapshot.snapshot_id
    c[0].download_button("Download JSON", sess.export_json(), f"security-review-{sid}.json", "application/json")
    c[1].download_button("Download report (Markdown)", sess.export_markdown(), f"security-review-{sid}.md", "text/markdown")
    c[2].download_button("Download findings CSV", sess.export_csv(), f"security-review-{sid}.csv", "text/csv")
    st.markdown("**GitHub review comment preview** (not published — publishing requires separate authorization and is "
                "not implemented in this version)")
    mode = st.selectbox("Preview from mode", [m for m in MODES if m in sess.current_results()])
    prev = sess.pr_preview(mode)
    if prev:
        if prev.get("blocking_reasons"):
            st.info("Not publishable: " + "; ".join(prev["blocking_reasons"]))
        if prev.get("excluded"):
            st.caption(f"{len(prev['excluded'])} findings excluded (not confirmed or no validated evidence)")
        st.code(json.dumps(prev["payload"], indent=2), language="json")


def main() -> None:
    st.set_page_config(page_title="Security Analysis Dashboard", page_icon="🛡️", layout="wide")
    sess = get_session()
    header(sess)
    source_panel(sess)
    st.divider()
    controls(sess)
    st.divider()
    cards(sess)
    st.divider()
    t1, t2, t3, t6, t4, t5 = st.tabs(["Comparison", "Findings & evidence", "Benchmark", "Evaluation metrics",
                                      "Export / PR preview", "Log"])
    with t1:
        comparison_view(sess)
    with t2:
        findings_view(sess)
    with t3:
        benchmark_view(sess)
    with t6:
        evaluation_metrics_view()
    with t4:
        export_view(sess)
    with t5:
        st.code("\n".join(sess.log[-300:]) or "(empty)")


main()
