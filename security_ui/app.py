"""Security Analysis Dashboard (Streamlit).

Launch (binds to localhost only):
    streamlit run security_ui/app.py --server.address localhost

All analysis is delegated to security_ui.controller -> security_agent.pipeline (same backend as the CLI).
Untrusted text (source code, model output, scanner messages) is never rendered as HTML.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import tempfile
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
from security_ui.controller import (MODES, bug_counts, slide_summary, DashboardSession, EvaluationOutputError,  # noqa: E402
                                    find_evaluation_dirs, fix_checklist, load_evaluation_output, metrics_table)

STATE_STYLE = {  # state -> (label, text colour, background)
    "completed": ("Completed", "#14532D", "#D3F0DD"), "partial": ("Partial", "#7A3E00", "#FFE5C2"),
    "failed": ("Failed", "#7F1D1D", "#FAD4D4"), "blocked": ("Blocked", "#7F1D1D", "#FAD4D4"),
    "error": ("Error", "#7F1D1D", "#FAD4D4"), "not_run": ("Not run", "#3B4A66", "#D5DEEE"),
}


def state_pill(state: str, mock: bool = False) -> str:
    label, fg, bg = STATE_STYLE.get(state, ("Unknown", "#3B4A66", "#D5DEEE"))
    pill = (f"<span style='display:inline-block;padding:3px 12px;border-radius:999px;font-size:.85rem;"
            f"font-weight:600;color:{fg};background:{bg}'>{label}</span>")
    if mock:
        pill += ("<span style='margin-left:6px;padding:3px 10px;border-radius:999px;font-size:.85rem;"
                 "font-weight:600;color:#3B4A66;background:#FFFFFF'>Mock</span>")
    return pill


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
    s = sess.settings
    allowed, reason = s.model_gate()
    if s.provider == "mock":
        pill = "Model: MOCK (illustrative)"
    elif not allowed:
        pill = "Model calls blocked"
    else:
        pill = f"Model {s.model_name} · {s.endpoint_host}"
    st.markdown(
        "<div class='hero'><div class='hero-t'>Security Analysis Dashboard</div>"
        "<div class='hero-s'>Agentic Python Security Review · DLM03 DevOps and LLMs · HSLU MSc Applied Data Science and AI</div>"
        "<div class='hero-s'>Lecturers: Dr. Diego Antognini, Vincent Coriou, Dr. Claudiu-Cristian Musat</div>"
        f"<span class='hero-pill'>{html.escape(pill)}</span></div>", unsafe_allow_html=True)
    st.caption("Compare traditional scanning, a standalone LLM and the combined agent on one pinned snapshot. "
               "A higher finding count is not evidence of better accuracy.")
    if s.provider == "mock":
        st.warning("Model backend: **MOCK**. LLM-only and combined results are illustrative placeholders, not model "
                   "results. Configure a permitted backend in `.env` (see START_HERE.md).", icon="🧪")
    elif not allowed:
        st.error(f"Model calls are blocked: {esc(reason)}", icon="⛔")


def steps(sess: DashboardSession) -> None:
    cur = 1 if sess.snapshot is None else (2 if not sess.current_results() else 3)
    parts = []
    for i, label in ((1, "Pin a snapshot"), (2, "Run the modes"), (3, "Review the results")):
        cls = "on" if i == cur else ("done" if i < cur else "")
        parts.append(f"<div class='step {cls}'><b>{i}</b> {label}</div>")
    st.markdown("<div class='steps'>" + "".join(parts) + "</div>", unsafe_allow_html=True)


def stat(label: str, value, small: bool = False) -> str:
    return (f"<div class='stat'><div class='stat-l'>{html.escape(str(label))}</div>"
            f"<div class='stat-v{' sm' if small else ''}'>{html.escape(str(value))}</div></div>")


def pygoat_set(folder: str) -> tuple[str, dict[str, str]]:
    """Copy every case of an evaluation set into one temp folder under neutral names (c_<hash>), so a whole set can be
    pinned as one snapshot without folder names like `_vuln` / `_safe` reaching the model. Returns (path, mapping)."""
    key = f"pygoat_tmp_{folder}"
    if key not in st.session_state:
        src = ROOT / "evaluation" / folder / "cases"
        dest = Path(tempfile.mkdtemp(prefix="pygoat_set_"))
        mapping = {}
        for case in sorted(d for d in src.iterdir() if d.is_dir()):
            neutral = "c_" + hashlib.sha256(case.name.encode()).hexdigest()[:6]
            shutil.copytree(case, dest / neutral, ignore=shutil.ignore_patterns("__pycache__"))
            mapping[neutral] = case.name
        st.session_state[key] = (str(dest), mapping)
    return st.session_state[key]


def source_panel(sess: DashboardSession) -> None:
    st.subheader("Repository")
    kind_label = st.segmented_control("Source", ["Invoice example", "PyGoat examples", "Local folder",
                                                 "GitHub repository", "GitHub pull request"], default="Invoice example",
                                      label_visibility="collapsed") or "Invoice example"
    kind = {"Invoice example": "demo", "PyGoat examples": "local", "Local folder": "local",
            "GitHub repository": "github", "GitHub pull request": "github_pr"}[kind_label]
    value, ref, pr = "", None, None
    c1, c2 = st.columns([3, 1])
    selected = kind_label
    if kind_label == "PyGoat examples":
        sets = {"Pattern bugs (command injection, SQL injection, crypto, integrity, SSRF)": "external_pygoat",
                "Logic bugs (access control: cookie admin, record access, client role)": "external_pygoat_logic"}
        group = c1.selectbox("Set", list(sets))
        selected = f"PyGoat examples · {group.split(' (')[0]}"
        value, mapping = pygoat_set(sets[group])
        sess.register_labeled_set(value, ROOT / "evaluation" / sets[group], mapping)
        c1.caption(f"All {len(mapping)} cases of this set are analysed together, under neutral names so the model "
                   "cannot read the answer from a folder name. Code from PyGoat, a public app with planted bugs "
                   "(MIT licence); the model may have seen it during training.")
        with c1.expander("Which neutral name is which case"):
            st.table(pd.DataFrame(sorted(mapping.items()), columns=["Name the model sees", "Real case"]))
    elif kind == "local":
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
        c1.write("Invoice app (`examples/demo_invoice_app`) with known, labeled logic bugs (missing ownership check, path "
                 "traversal across files, reset token), so the scores below are available.")
    if st.button("Pull latest code / pin snapshot", type="primary"):
        try:
            with st.spinner("Preparing read-only snapshot…"):
                sess.pull(kind, value, ref, pr)
                st.session_state["pinned_label"] = selected
            st.success("Snapshot pinned.")
        except Exception as exc:
            st.error(f"Intake failed: {esc(exc)}")
    snap = sess.snapshot
    if snap:
        pinned = st.session_state.get("pinned_label", "unknown source")
        st.markdown(f"<div class='pinned'>Pinned snapshot: <b>{html.escape(pinned)}</b> · everything below belongs to it"
                    "</div>", unsafe_allow_html=True)
        if pinned != selected:
            st.warning(f"The source above is set to **{esc(selected)}**, but the pinned snapshot is "
                       f"**{esc(pinned)}**. The results below are for the pinned one. Click Pull to switch.", icon="⚠️")
        cols = st.columns(4)
        cols[0].markdown(stat("Snapshot", snap.snapshot_id, True), unsafe_allow_html=True)
        cols[1].markdown(stat("Commit", (snap.commit or "n/a")[:12], True), unsafe_allow_html=True)
        cols[2].markdown(stat("Python files", len(snap.python_files)), unsafe_allow_html=True)
        cols[3].markdown(stat("Skipped files", len(snap.skipped)), unsafe_allow_html=True)
        st.caption(f"Source: {source_label(snap.source)} · ref {esc(snap.ref)} · fetched {sess.fetched_at} UTC"
                   + (" · ⚠️ worktree had uncommitted changes (snapshot = working tree)" if snap.dirty else "")
                   + (f" · PR scope: {len(snap.changed_files)} changed files" if snap.changed_files else ""))
        left_out = changed_but_skipped(snap)
        if left_out:
            st.warning("Changed in this PR but NOT analysed: "
                       + ", ".join(f"{esc(s['path'])} ({esc(s['reason'])})" for s in left_out[:10]))


def controls(sess: DashboardSession) -> None:
    st.subheader("Run")
    disabled = sess.snapshot is None
    c = st.columns(4)
    actions = st.session_state.pop("queued_run", None) or []
    if c[0].button("Traditional scan (A)", key="top_scanner", disabled=disabled, width="stretch"):
        actions = ["scanner"]
    if c[1].button("LLM-only review (B)", key="top_llm", disabled=disabled, width="stretch"):
        actions = ["llm"]
    if c[2].button("AI agent (C)", key="top_combined", disabled=disabled, width="stretch"):
        actions = ["combined"]
    if c[3].button("Run comparison (A+B+C)", disabled=disabled, width="stretch", type="primary"):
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
    st.subheader("Results by mode")
    bench = sess.benchmark()  # None unless the snapshot has an answer file (invoice example, PyGoat sets)
    cols = st.columns(3)
    for col, m in zip(cols, MODES):
        card = sess.mode_card(m)
        with col.container(border=True, key=f"card_{m}"):
            st.markdown(f"**{card['label'].replace('Combined agent', 'AI agent')}**")  # display name only
            state = card["state"]
            if state == "not_run":
                st.markdown(state_pill(state), unsafe_allow_html=True)
                st.caption("Not run on this snapshot." if sess.snapshot else "Pin a snapshot first.")
                continue
            st.markdown(state_pill(state, bool(card.get("illustrative"))), unsafe_allow_html=True)
            bc = bug_counts(bench, m)
            if bc:
                st.markdown(f"<div class='bugline'>Labelled vulnerabilities found <b>{bc['found']} of {bc['bugs']}</b></div>"
                            "<div class='bugnote'>Counts only the vulnerabilities in the answer file. Other real findings "
                            "(for example debug mode, hardcoded secrets) are listed but not scored.</div>",
                            unsafe_allow_html=True)
            if state == "error":
                st.error(esc(card["detail"]))
                continue
            if card.get("stale"):
                st.warning("Result belongs to a different snapshot.")
            fc = card["finding_count"]
            confirmed = (card["by_status"] or {}).get("confirmed")
            if not bc:  # no answer file for this code: show the raw count, clearly labelled
                if confirmed is not None:
                    st.metric("Confirmed", confirmed,
                              help=f"{fc} candidates were examined; the rest were checked and dismissed as safe.")
                elif fc and set(card["by_status"] or {}) == {"not_investigated"}:
                    st.metric("Warnings (not checked)", fc,
                              help="Raw scanner warnings. Nobody has checked them, so this is not a count of real bugs.")
                else:
                    st.metric("Findings", "n/a" if fc is None else fc,
                              help="n/a means the run failed or was blocked; it is not zero findings.")
            if state in ("partial", "failed", "blocked"):
                st.caption(f"⚠️ {esc(card['status_detail'])}")
            with st.expander("Details"):
                if bc:
                    st.caption(f"False alarms: {bc['false_alarms']} of {bc['safe']} safe cases flagged")
                if fc is not None:
                    st.caption(f"{fc} raw findings" + (f" · confirmed {confirmed}" if confirmed is not None else ""))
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
    all_modes = sorted(df["mode"].unique())
    modes = f1.multiselect("Mode", all_modes, default=["combined"] if "combined" in all_modes else all_modes)
    all_statuses = sorted(df["status"].unique())
    # Scanner rows are never "confirmed" (nobody checked them), so a scanner-only view must not hide them.
    default_status = all_statuses if modes == ["scanner"] else (["confirmed"] if "confirmed" in all_statuses else all_statuses)
    statuses = f2.multiselect("Status", all_statuses, default=default_status)
    cats = f3.multiselect("Category", sorted(df["category"].unique()), default=sorted(df["category"].unique()))
    view = df[df["mode"].isin(modes) & df["status"].isin(statuses) & df["category"].isin(cats)]
    if "scored as" in df.columns:
        sc_all = sorted(df["scored as"].unique())
        scored = st.multiselect("Scored as", sc_all, default=sc_all,
                                help="found = a labelled vulnerability; false alarm = a safe look-alike flagged; "
                                     "not scored = real findings outside the answer file")
        view = view[view["scored as"].isin(scored)]
    view = view.reset_index(drop=True)
    if view.empty:
        st.info("No findings match the filters.")
        return
    row_colour = {"agent_discovery": "#D3F0DD", "llm_review": "#DDE9FB"}  # agent green, LLM alone blue, scanners yellow
    event = st.dataframe(
        view.style.apply(lambda r: [f"background-color: {row_colour.get(r['source'], '#FFF4CC')}"] * len(r), axis=1),
        width="stretch", hide_index=True, on_select="rerun", selection_mode="single-row")
    n_agent = int((view["source"] == "agent_discovery").sum())
    n_llm = int((view["source"] == "llm_review").sum())
    n_scan = len(view) - n_agent - n_llm
    st.caption(f"{n_agent} agent discovery · {n_llm} LLM only · {n_scan} traditional scanner · "
               "click a row to open the finding")
    picked = event.selection.rows[0] if event.selection.rows else 0
    picked = picked if picked < len(view) else 0
    mode, fid = view.loc[picked, "mode"], view.loc[picked, "id"]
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
            if label == "Impact":  # model text: HTML-escaped, never rendered as markup
                if val:
                    st.markdown(f"<div style='color:#8B1A1A;margin-bottom:.6rem'><b>{label}:</b> "
                                f"{html.escape(str(val))}</div>", unsafe_allow_html=True)
                else:
                    st.caption("Impact: not stated by the model for this finding.")
            elif val:
                st.markdown(f"**{label}:** {esc(val)}")
        if f.related_files:
            st.markdown("**Related files:** " + esc(", ".join(f.related_files)))
        st.markdown(f"**Evidence** (validation: `{f.evidence_status.value}`)")
        if not f.evidence:
            st.caption("No validated source evidence.")
        for i, ev in enumerate(f.evidence):
            at_bug = ev.path == f.path and ev.start_line <= f.end_line and ev.end_line >= f.start_line
            st.caption(f"{esc(ev.path)}:{ev.start_line}-{ev.end_line} · {ev.status.value}"
                       + (" · where the bug is" if at_bug else ""))
            with st.container(key=f"evbug_{i}" if at_bug else f"evok_{i}"):  # keys drive the CSS: red = the bug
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
    if st.button("Propose and verify a fix", key=f"fix-{mode}-{f.id}"):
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


def bugs_found_view() -> None:
    """The slides' table, read from the saved evaluation runs (no model calls, nothing recomputed)."""
    found, alarms = slide_summary()
    st.markdown("#### Bugs found on each test set")
    st.dataframe(pd.DataFrame(found), hide_index=True, width="stretch")
    st.markdown("#### False alarms on safe code")
    st.dataframe(pd.DataFrame(alarms), hide_index=True, width="stretch")
    st.caption("First run of each saved evaluation (gpt-4.1-mini), the same numbers as in the presentation. Only my "
               "benchmark was frozen before the runs; PyGoat is public. Small sets: indications, not proof. "
               "Details per category: the Evaluation metrics tab.")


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
    sess = get_session()
    header(sess)
    steps(sess)
    source_panel(sess)
    st.divider()
    controls(sess)
    st.divider()
    cards(sess)
    st.divider()
    t2, t3, t5 = st.tabs(["Findings & evidence", "Benchmark", "Log"])
    with t2:
        findings_view(sess)
    with t3:
        benchmark_view(sess)
    with t5:
        st.code("\n".join(sess.log[-300:]) or "(empty)")


st.set_page_config(page_title="Security Analysis Dashboard", page_icon="🛡️", layout="wide")
st.logo(str(ROOT / "security_ui" / "assets" / "hslu-logo-white.svg"), size="large")
CSS = """<style>
[data-testid="stSidebarHeader"]{height:auto;padding-top:1.2rem;padding-bottom:.8rem}
[data-testid="stLogo"]{height:4.5rem;max-width:100%}
.hero{background:#0A1F44;border-radius:16px;padding:26px 32px;margin-bottom:14px}
.hero-t{color:#fff;font-size:2.3rem;font-weight:700;line-height:1.15;margin-bottom:6px}
.hero-s{color:#B8C7E0;font-size:.95rem;margin-bottom:2px}
.hero-pill{display:inline-block;margin-top:12px;padding:4px 14px;border-radius:999px;background:#14316B;color:#8FB0E3;font-size:.85rem;font-weight:600}
.steps{display:flex;gap:10px;margin:6px 0 10px}
.step{flex:1;padding:10px 16px;border-radius:12px;background:#EAF0FA;color:#3B4A66;font-size:.95rem}
.step b{display:inline-block;width:1.6rem;height:1.6rem;line-height:1.6rem;text-align:center;border-radius:50%;background:#fff;color:#0B3D91;margin-right:8px}
.step.on{background:#0B3D91;color:#fff;font-weight:600}
.step.done{background:#D3F0DD;color:#14532D}
.bugline{background:#fff;border-radius:10px;padding:10px 14px;margin:8px 0;color:#0A1F44;font-size:1.05rem;line-height:1.6}
.bugnote{color:#5A6A85;font-size:.8rem;margin:-2px 0 6px}
.pinned{background:#0B3D91;color:#fff;border-radius:10px;padding:8px 14px;margin:6px 0;font-size:.95rem}
.stat{background:#EAF0FA;border-radius:12px;padding:14px 18px}
.stat-l{color:#3B4A66;font-size:.85rem;margin-bottom:2px}
.stat-v{color:#0A1F44;font-size:2.1rem;font-weight:500;line-height:1.2}
.stat-v.sm{font-size:1.15rem;font-family:'JetBrains Mono',monospace;padding-top:.7rem;padding-bottom:.5rem}
hr{border-color:#DCE5F4 !important;margin:.8rem 0 !important}
div[class*="st-key-card_"]{background:#EAF0FA;border-color:#EAF0FA;border-radius:12px;min-height:200px}
div[class*="st-key-top_"] button{background:#F4F8FE;border-color:#8FB0E3;color:#0B3D91;font-weight:600}
div[class*="st-key-top_"] button:hover{background:#EAF0FA;border-color:#0B3D91}
div[class*="st-key-evbug_"] [data-testid="stCode"],div[class*="st-key-evbug_"] [data-testid="stCode"] pre{background:#FBE3E3 !important}
div[class*="st-key-fix-"] button{background:#D3F0DD;border-color:#9AD3AE;color:#14532D;font-weight:600}
div[class*="st-key-fix-"] button:hover{background:#BFE8CD;border-color:#6FBF8B;color:#14532D}
</style>"""
st.markdown(CSS, unsafe_allow_html=True)
main()
