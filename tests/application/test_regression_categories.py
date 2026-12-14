"""Cross-category regression suite (SEC-012).

Offline only: no real scanners, no model, no network. Scanner output comes from recorded (or clearly
labeled synthetic) JSON under tests/fixtures/recorded_scanners/; model output comes from scripted
`MockBackend` responses. Fixtures are the development cases (evaluation/development/cases) and the demo
app (examples/demo_invoice_app) -- never evaluation/benchmark.

Every test pins concrete values so a change to a fixture, a heuristic, the scanner normalization, the
evidence validator, the comparison clustering or the scoring protocol shows up as a failure. When such a
change is intentional, update the expected values here together with the change.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from security_agent import pipeline, scanners
from security_agent.agent import investigate
from security_agent.code_index import CodeIndex
from security_agent.compare import compare_runs
from security_agent.config import CUSTOM_RULES_DIR, Limits, Settings
from security_agent.discovery import candidates_from_scanner, discover_candidates, merge_candidates
from security_agent.evaluation import aggregate, score_case
from security_agent.evidence import validate_finding
from security_agent.findings import (Category, EvidenceStatus, Finding, FindingSource, InvestigationStatus,
                                     RunResult, Usage, stable_finding_id)
from security_agent.llm import ChatResponse, MockBackend, ToolCall
from security_agent.snapshot import snapshot_local
from security_agent.tools import InvestigationTools

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo_invoice_app"
DEV = ROOT / "evaluation" / "development"
DEV_CASES = DEV / "cases"
FIXTURES = ROOT / "tests" / "fixtures" / "recorded_scanners"

IDOR, PT, RAND = Category.IDOR, Category.PATH_TRAVERSAL, Category.INSECURE_RANDOMNESS

# --------------------------------------------------------------------------- helpers


def load_dataset(path: Path) -> dict:
    return json.loads(path.read_text())


def dev_case(case_id: str) -> dict:
    return next(c for c in load_dataset(DEV / "ground_truth.json")["cases"] if c["case_id"] == case_id)


def demo_case() -> dict:
    return load_dataset(ROOT / "evaluation" / "demo_labels.json")["cases"][0]


def tc(name: str, args: dict, i: int = 1) -> ChatResponse:
    return ChatResponse(None, [ToolCall(f"t{i}", name, json.dumps(args))], 10, 5, "scripted")


def keys(cands) -> set[tuple]:
    return {(c.category, c.path, c.function) for c in cands}


def fake_scanner_subprocess(snapshot_root: Path, bandit: str | None, stock: str | None, custom: str | None):
    """Replace subprocess.run inside security_agent.scanners: returns recorded JSON, never runs a tool.

    Each argument is a fixture file name (or None for a recorded empty result)."""
    empty_bandit = json.dumps({"results": [], "errors": [], "metrics": {"_totals": {}}})
    empty_semgrep = json.dumps({"results": [], "errors": [], "paths": {"scanned": []}})

    def load(name: str | None, empty: str) -> str:
        if name is None:
            return empty
        return (FIXTURES / name).read_text().replace("{ROOT}", str(snapshot_root))

    def fake_run(cmd, **kw):
        if "--version" in cmd:
            return SimpleNamespace(stdout="recorded 0.0\n", stderr="", returncode=0)
        if cmd[0].endswith("bandit"):
            return SimpleNamespace(stdout=load(bandit, empty_bandit), stderr="", returncode=1)
        if str(CUSTOM_RULES_DIR) in cmd:
            return SimpleNamespace(stdout=load(custom, empty_semgrep), stderr="", returncode=0)
        return SimpleNamespace(stdout=load(stock, empty_semgrep), stderr="", returncode=0)

    return fake_run


@pytest.fixture
def recorded_scanners(monkeypatch):
    """Install recorded scanner output for a given snapshot; returns an installer function."""
    pipeline.clear_scan_cache()
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/recorded/" + n)

    def install(snapshot, bandit=None, stock=None, custom=None):
        monkeypatch.setattr(scanners.subprocess, "run", fake_scanner_subprocess(snapshot.path, bandit, stock, custom))

    yield install
    pipeline.clear_scan_cache()


def make_run(mode: str, findings: list[Finding], status: str = "completed", snapshot_id: str = "snap-1") -> RunResult:
    return RunResult(run_id=f"{mode}-test", mode=mode, status=status, snapshot={"snapshot_id": snapshot_id,
                     "content_hash": "h-" + snapshot_id}, started_at="t0", finished_at="t1", elapsed_s=1.0,
                     config={"provider": "mock", "model_name": "mock"}, findings=findings)


def fnd(category: Category, path: str, start: int, end: int | None = None, status=InvestigationStatus.CONFIRMED,
        source=FindingSource.AGENT_DISCOVERY, rule: str | None = None, title: str | None = None) -> Finding:
    return Finding(category=category, title=title or f"{category.value} at {path}:{start}", path=path,
                   start_line=start, end_line=end or start, source=source, status=status, rule_id=rule)


# --------------------------------------------------------------------------- 1. discovery per fixture

# (category, path, function, start_line, end_line) of every candidate nominated by the heuristics.
EXPECTED_DEV_CANDIDATES = {
    "idor_vuln_01": {(IDOR, "app.py", "get_order", 14, 20)},
    "idor_safe_01": {(IDOR, "app.py", "get_order", 14, 20)},
    "idor_vuln_02_crossfile": {(IDOR, "shop/views.py", "show_document", 9, 13),
                               (IDOR, "shop/services.py", "load_document", 6, 10)},
    "idor_safe_02_crossfile": {(IDOR, "shop/views.py", "show_document", 9, 13),
                               (IDOR, "shop/services.py", "load_document", 6, 10)},
    "pt_vuln_01": {(PT, "app.py", "download_export", 12, 12)},
    "pt_safe_01": {(PT, "app.py", "download_export", 15, 15)},
    "pt_vuln_02_crossfile": {(PT, "media/files.py", "load_image", 10, 10)},
    "pt_safe_02_crossfile": {(PT, "media/files.py", "load_image", 10, 10)},
    "rand_vuln_01": {(RAND, "accounts.py", "issue_reset_code", 9, 9)},
    "rand_safe_01": {(RAND, "simulation.py", "simulate_queue", 9, 9)},
}


def test_expected_table_covers_every_development_case():
    case_ids = {c["case_id"] for c in load_dataset(DEV / "ground_truth.json")["cases"]}
    assert case_ids == set(EXPECTED_DEV_CANDIDATES)
    assert {p.name for p in DEV_CASES.iterdir() if p.is_dir()} == set(EXPECTED_DEV_CANDIDATES)


@pytest.mark.parametrize("case_id", sorted(EXPECTED_DEV_CANDIDATES))
def test_discovery_candidates_per_development_case(case_id, store):
    snap = snapshot_local(DEV_CASES / case_id, store)
    cands = discover_candidates(CodeIndex(snap))
    got = {(c.category, c.path, c.function, c.start_line, c.end_line) for c in cands}
    assert got == EXPECTED_DEV_CANDIDATES[case_id]
    # nominations stay inside the case's labeled category (no cross-category noise) ...
    labeled = {Category(i["category"]) for i in dev_case(case_id)["instances"]}
    assert {c.category for c in cands} == labeled
    # ... and every nomination overlaps a labeled location of that case (vulnerable AND safe variants are
    # nominated: discovery is recall-oriented, the investigation decides).
    locs = [loc for i in dev_case(case_id)["instances"] for loc in i["locations"]]
    for c in cands:
        assert any(loc["path"] == c.path and c.start_line <= loc["end_line"] and loc["start_line"] <= c.end_line
                   for loc in locs), (case_id, c.path, c.start_line)


def test_cross_file_candidates_carry_related_files(store):
    for case_id, path, related in (("idor_vuln_02_crossfile", "shop/services.py", ["shop/views.py"]),
                                   ("pt_vuln_02_crossfile", "media/files.py", ["media/api.py"])):
        cands = discover_candidates(CodeIndex(snapshot_local(DEV_CASES / case_id, store)))
        c = next(c for c in cands if c.path == path)
        assert c.related_files == related
        assert c.priority in (2, 3)


def test_discovery_does_not_nominate_helpers_without_route_or_safe_apis(store):
    # repository/decorator helpers are not reachable from a route directly -> never nominated
    for case_id in ("idor_vuln_02_crossfile", "idor_safe_02_crossfile"):
        cands = discover_candidates(CodeIndex(snapshot_local(DEV_CASES / case_id, store)))
        assert not any(c.path in ("shop/repository.py", "shop/security.py") for c in cands)
    demo = discover_candidates(CodeIndex(snapshot_local(DEMO, store)))
    functions = {c.function for c in demo}
    # secrets-based session id, seeded random.Random simulation, auth helpers, user lookup, list endpoint
    for fn in ("new_session_id", "simulate_monthly_revenue", "current_user", "require_invoice_owner",
               "get_user", "list_invoices", "list_invoices_for_user", "download_attachment", "password_reset"):
        assert fn not in functions, fn
    assert not any(c.path == "app/auth.py" for c in demo)


EXPECTED_DEMO_CANDIDATES = {
    (IDOR, "app/db.py", "get_invoice_by_id"),
    (IDOR, "app/db.py", "get_invoice_for_user"),
    (IDOR, "app/routes_invoices.py", "view_invoice"),
    (IDOR, "app/routes_invoices.py", "view_invoice_v2"),
    (IDOR, "app/routes_invoices.py", "invoice_summary"),
    (PT, "app/storage.py", "read_attachment"),
    (PT, "app/storage.py", "read_report"),
    (PT, "app/storage.py", "read_template"),
    (RAND, "app/forecast.py", "sample_invoices_for_qa"),
    (RAND, "app/tokens.py", "new_password_reset_token"),
}


def test_discovery_demo_app_exact_candidates_and_label_coverage(demo_snapshot):
    cands = discover_candidates(CodeIndex(demo_snapshot))
    assert keys(cands) == EXPECTED_DEMO_CANDIDATES
    assert len(cands) == 10
    lines = {c.function: (c.start_line, c.end_line) for c in cands}
    assert lines["view_invoice"] == (13, 19)
    assert lines["read_attachment"] == (12, 12)
    assert lines["new_password_reset_token"] == (9, 9)
    # every labeled instance (vulnerable and safe) of the demo has an overlapping candidate
    for inst in demo_case()["instances"]:
        assert any(c.category.value == inst["category"] and any(
            loc["path"] == c.path and c.start_line <= loc["end_line"] + 1 and loc["start_line"] <= c.end_line
            for loc in inst["locations"]) for c in cands), inst["instance_id"]
    # randomness can be switched off without affecting the primary categories
    no_rand = discover_candidates(CodeIndex(demo_snapshot), include_randomness=False)
    assert keys(no_rand) == {k for k in EXPECTED_DEMO_CANDIDATES if k[0] != RAND}


def test_discovery_reacts_to_fixture_change(tmp_path, store):
    """The nomination depends on the fixture's shape: renaming the id parameter removes it, and moving the
    lookup to a new line moves the candidate."""
    src = (DEV_CASES / "idor_vuln_01" / "app.py").read_text()
    renamed = tmp_path / "idor_renamed"
    renamed.mkdir()
    (renamed / "app.py").write_text(src.replace("order_id", "order_ref"))
    assert discover_candidates(CodeIndex(snapshot_local(renamed, store))) == []
    shifted = tmp_path / "idor_shifted"
    shifted.mkdir()
    (shifted / "app.py").write_text("# added header line\n" + src)
    cands = discover_candidates(CodeIndex(snapshot_local(shifted, store)))
    assert [(c.function, c.start_line, c.end_line) for c in cands] == [("get_order", 15, 21)]


# --------------------------------------------------------------------------- 2. scanner normalization + dedup


def test_recorded_scanner_output_normalization_and_dedup(demo_snapshot, mock_settings, recorded_scanners):
    recorded_scanners(demo_snapshot, bandit="demo_bandit.json", stock="demo_semgrep_stock_synthetic.json",
                      custom="demo_semgrep_custom.json")
    runs, raw, deduped = scanners.run_scanners(demo_snapshot, mock_settings, None)
    assert [(r.tool, r.label, r.ok) for r in runs] == [("bandit", "stock", True), ("semgrep", "stock", True),
                                                       ("semgrep", "custom", True)]
    assert [r.raw_result_count for r in runs] == [3, 5, 1]
    assert runs[1].parse_errors == ["app/auth.py: synthetic: skipped file"]
    assert len(raw) == 9

    got_raw = sorted((f.source.value, f.rule_id, f.category.value, f.path, f.start_line, f.end_line) for f in raw)
    assert got_raw == sorted([
        ("bandit", "B311", "insecure_randomness", "app/forecast.py", 7, 7),
        ("bandit", "B311", "insecure_randomness", "app/forecast.py", 17, 17),
        ("bandit", "B311", "insecure_randomness", "app/tokens.py", 9, 9),
        # stock rule-id prefix of a local checkout is stripped; no CWE -> rule-id fallback
        ("semgrep", "python.flask.security.injection.path-traversal-open.path-traversal-open", "path_traversal",
         "app/storage.py", 12, 12),
        # CWE given as a plain string
        ("semgrep", "python.django.security.audit.unvalidated-object-lookup", "missing_object_authorization",
         "app/routes_invoices.py", 16, 16),
        ("semgrep", "python.lang.security.audit.formatted-sql-query", "sql_injection", "app/db.py", 20, 20),
        # unmapped rule -> other (never silently dropped)
        ("semgrep", "python.flask.security.audit.debug-enabled", "other", "app/__init__.py", 8, 8),
        ("semgrep", "python.lang.security.audit.insecure-prng", "insecure_randomness", "app/tokens.py", 9, 9),
        ("semgrep", "custom:random-used-for-token", "insecure_randomness", "app/tokens.py", 9, 9),
    ])
    by_rule = {f.rule_id: f for f in raw}
    assert by_rule["B311"].cwe == "CWE-330" and by_rule["B311"].severity.value == "low"
    assert by_rule["B311"].confidence.value == "high"
    pt = by_rule["python.flask.security.injection.path-traversal-open.path-traversal-open"]
    assert pt.cwe == "CWE-22" and pt.severity.value == "high" and pt.confidence.value == "low"
    assert by_rule["python.lang.security.audit.formatted-sql-query"].severity.value == "info"

    # dedup: the three tokens.py:9 randomness reports collapse into the Bandit finding
    assert len(deduped) == 7
    tok = [f for f in deduped if f.path == "app/tokens.py"]
    assert len(tok) == 1 and tok[0].source == FindingSource.BANDIT and tok[0].rule_id == "B311"
    assert tok[0].also_reported_by == ["semgrep:custom:random-used-for-token",
                                       "semgrep:python.lang.security.audit.insecure-prng"]
    # forecast.py lines 7 and 17 are far apart -> stay separate
    assert sorted(f.start_line for f in deduped if f.path == "app/forecast.py") == [7, 17]
    by_cat: dict[str, int] = {}
    for f in deduped:
        by_cat[f.category.value] = by_cat.get(f.category.value, 0) + 1
    assert by_cat == {"insecure_randomness": 3, "path_traversal": 1, "missing_object_authorization": 1,
                      "sql_injection": 1, "other": 1}
    # finding ids are stable (persisted in results and used by the comparison and PR preview)
    assert all(f.id == stable_finding_id(f) for f in deduped)
    # pinned literal: sha256("bandit|insecure_randomness|app/tokens.py|9|B311")[:12]
    assert tok[0].id == "F-3ef80900a1c2"


EXPECTED_DEMO_ORDER = [
    (3, "view_invoice"), (3, "view_invoice_v2"), (3, "invoice_summary"),
    (3, "read_attachment"), (3, "read_report"), (3, "read_template"),
    (2, "get_invoice_by_id"), (2, "get_invoice_for_user"),
    (1, "simulate_monthly_revenue"), (1, "sample_invoices_for_qa"), (1, "new_password_reset_token"),
]


def test_scanner_candidates_merge_with_discovery_on_demo(demo_snapshot, mock_settings, recorded_scanners):
    recorded_scanners(demo_snapshot, bandit="demo_bandit.json", custom="demo_semgrep_custom.json")
    _, _, deduped = scanners.run_scanners(demo_snapshot, mock_settings, None)
    index = CodeIndex(demo_snapshot)
    merged = merge_candidates(candidates_from_scanner(index, deduped), discover_candidates(index))
    by_key = {(c.category, c.path, c.function): c for c in merged}
    tok = by_key[(RAND, "app/tokens.py", "new_password_reset_token")]
    assert tok.origin == "scanner+discovery" and len(tok.scanner_finding_ids) == 1
    # B311 on random.Random(seed) is a scanner-only candidate (discovery skips the seeded instance)
    sim = by_key[(RAND, "app/forecast.py", "simulate_monthly_revenue")]
    assert sim.origin == "scanner"
    assert by_key[(RAND, "app/forecast.py", "sample_invoices_for_qa")].origin == "scanner+discovery"
    assert len(merged) == 11
    # investigation order: priority (route handlers / sinks first), then path, then line
    assert [(c.priority, c.function) for c in merged] == EXPECTED_DEMO_ORDER


def test_recorded_pt_scanner_finding_maps_to_path_traversal(store, mock_settings, recorded_scanners):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    recorded_scanners(snap, custom="pt_vuln_01_semgrep_custom.json")
    runs, raw, deduped = scanners.run_scanners(snap, mock_settings, None)
    assert all(r.ok for r in runs)
    assert [(f.category, f.path, f.start_line, f.end_line, f.rule_id) for f in deduped] == [
        (PT, "app.py", 11, 12, "custom:open-with-request-derived-path")]
    cands = merge_candidates(candidates_from_scanner(CodeIndex(snap), deduped), discover_candidates(CodeIndex(snap)))
    assert len(cands) == 1 and cands[0].origin == "scanner+discovery" and cands[0].function == "download_export"


# --------------------------------------------------------------------------- 3. evidence validation

PT_VULN_QUOTE = "return send_file(os.path.join(EXPORT_DIR, name))"


def pt_conclusion(quote: str, start: int = 12, end: int = 12, status: str = "confirmed") -> dict:
    return {"status": status, "category": "path_traversal", "title": "Export path escapes EXPORT_DIR",
            "path": "app.py", "start_line": 10, "end_line": 12, "severity": "high", "confidence": "medium",
            "evidence": [{"path": "app.py", "start_line": start, "end_line": end, "quote": quote}],
            "rationale": "join without containment", "recommendation": "resolve + is_relative_to"}


def run_scripted_investigation(snap, conclusion: dict):
    idx = CodeIndex(snap)
    cand = discover_candidates(idx)[0]
    backend = MockBackend(script=[tc("read_file_range", {"path": "app.py", "start_line": 9, "end_line": 12}, 1),
                                  tc("submit_conclusion", conclusion, 2)])
    usage = Usage()
    out = investigate(cand, idx, InvestigationTools(idx, [], Limits()), backend, Settings.from_env(env={}), usage,
                      {}, tool_budget=8)
    assert out.stop_reason == "concluded" and backend.script == []
    return validate_finding(snap.path, out.finding, set(snap.files)), usage


def test_confirmed_finding_with_exact_quote_stays_confirmed(store):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    f, usage = run_scripted_investigation(snap, pt_conclusion(PT_VULN_QUOTE))
    assert f.status == InvestigationStatus.CONFIRMED and f.evidence_status == EvidenceStatus.VALID
    assert [e.status for e in f.evidence] == [EvidenceStatus.VALID]
    assert [t.tool for t in f.trace] == ["read_file_range", "submit_conclusion"]
    assert usage.llm_calls == 2 and usage.total_tokens == 30


@pytest.mark.parametrize("quote,start,end,why", [
    ("return send_file(safe_join(EXPORT_DIR, name))", 12, 12, "quote not found at cited lines"),  # fabricated
    (PT_VULN_QUOTE, 1, 1, "quote not found at cited lines"),  # real text, wrong lines (outside tolerance)
    (PT_VULN_QUOTE, 40, 40, "outside file"),  # beyond end of file
    ("   ", 12, 12, "empty quote"),
])
def test_unsupported_quote_downgrades_confirmed_to_uncertain(store, quote, start, end, why):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    f, _ = run_scripted_investigation(snap, pt_conclusion(quote, start, end))
    assert f.status == InvestigationStatus.UNCERTAIN
    assert f.evidence == [] and f.evidence_status == EvidenceStatus.INVALID
    assert why in f.limitations and "downgraded from confirmed to uncertain" in f.limitations


def test_quote_with_line_number_prefix_and_tolerance_is_accepted(store):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    # copied from read_file_range output including the "NN: " prefix, cited 2 lines off (tolerance)
    f, _ = run_scripted_investigation(snap, pt_conclusion("12:     " + PT_VULN_QUOTE, 10, 10))
    assert f.status == InvestigationStatus.CONFIRMED and f.evidence_status == EvidenceStatus.VALID


def test_evidence_in_file_outside_snapshot_is_rejected(store):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    f = Finding(category=PT, title="cross-file claim", path="app.py", start_line=12, end_line=12,
                source=FindingSource.LLM_REVIEW, status=InvestigationStatus.CONFIRMED,
                evidence=[{"path": "media/files.py", "start_line": 10, "end_line": 10, "quote": "open(path)"}])
    f = validate_finding(snap.path, f, set(snap.files))
    assert f.status == InvestigationStatus.UNCERTAIN and "file not in snapshot" in f.limitations


# --------------------------------------------------------------------------- 4. end-to-end mode C, scripted


@pytest.mark.parametrize("quote,expected_outcome,expected_status,abstentions", [
    (PT_VULN_QUOTE, "TP", "confirmed", 0),
    ("return send_file(os.path.realpath(name))", "FN", "uncertain", 1),
])
def test_combined_mode_scripted_scored_against_labels(store, mock_settings, recorded_scanners, quote,
                                                       expected_outcome, expected_status, abstentions):
    snap = snapshot_local(DEV_CASES / "pt_vuln_01", store)
    recorded_scanners(snap, custom="pt_vuln_01_semgrep_custom.json")
    backend = MockBackend(script=[tc("read_file_range", {"path": "app.py", "start_line": 9, "end_line": 12}, 1),
                                  tc("submit_conclusion", pt_conclusion(quote), 2)])
    res = pipeline.run_mode(snap, "combined", mock_settings, backend=backend)
    assert res.status == "completed" and res.illustrative is True
    assert res.coverage.candidates_total == 1 and res.coverage.candidates_investigated == 1
    assert len(res.findings) == 1
    f = res.findings[0]
    # scanner provenance is preserved on the agent's conclusion
    assert f.source == FindingSource.SEMGREP and f.rule_id == "custom:open-with-request-derived-path"
    assert f.status.value == expected_status
    score = score_case(dev_case("pt_vuln_01"), res, 5)
    assert [r["outcome"] for r in score["instances"]] == [expected_outcome]
    assert score["abstentions"] == abstentions and score["unmatched_positive"] == []
    # mode A on the same recorded output: the scanner finding is a positive -> TP
    res_a = pipeline.run_mode(snap, "scanner", mock_settings)
    assert [r["outcome"] for r in score_case(dev_case("pt_vuln_01"), res_a, 5)["instances"]] == ["TP"]


# --------------------------------------------------------------------------- 5. cross-mode comparison


def demo_three_modes(llm_status: str = "completed") -> dict[str, RunResult]:
    S = InvestigationStatus
    a = make_run("scanner", [
        fnd(RAND, "app/tokens.py", 9, source=FindingSource.BANDIT, rule="B311", status=S.NOT_INVESTIGATED),
        fnd(RAND, "app/forecast.py", 17, source=FindingSource.BANDIT, rule="B311", status=S.NOT_INVESTIGATED),
        fnd(PT, "app/storage.py", 12, source=FindingSource.SEMGREP, rule="custom:open", status=S.NOT_INVESTIGATED),
    ])
    b = make_run("llm", [
        fnd(IDOR, "app/routes_invoices.py", 15, 19, source=FindingSource.LLM_REVIEW),
        fnd(PT, "app/storage.py", 11, 13, status=S.UNCERTAIN, source=FindingSource.LLM_REVIEW),
        fnd(RAND, "app/forecast.py", 17, status=S.DISMISSED, source=FindingSource.LLM_REVIEW),
    ], status=llm_status)
    c = make_run("combined", [
        fnd(PT, "app/storage.py", 10, 13),
        fnd(RAND, "app/tokens.py", 8, 10),
        fnd(IDOR, "app/routes_invoices.py", 31, 36, status=S.DISMISSED),
        fnd(IDOR, "app/routes_invoices.py", 13, 19),
    ])
    return {"scanner": a, "llm": b, "combined": c}


def test_comparison_clusters_are_stable():
    comp = compare_runs(demo_three_modes())
    assert comp["same_snapshot"] is True and comp["same_model_config"] is True
    got = [(c["category"], c["path"], c["start_line"], c["end_line"], sorted(c["modes"]), c["reported_by"])
           for c in comp["clusters"]]
    assert got == [
        ("insecure_randomness", "app/forecast.py", 17, 17, ["llm", "scanner"], ["scanner"]),
        ("missing_object_authorization", "app/routes_invoices.py", 13, 19, ["combined", "llm"], ["llm", "combined"]),
        ("missing_object_authorization", "app/routes_invoices.py", 31, 36, ["combined"], []),
        ("path_traversal", "app/storage.py", 10, 13, ["combined", "llm", "scanner"], ["scanner", "llm", "combined"]),
        ("insecure_randomness", "app/tokens.py", 8, 10, ["combined", "scanner"], ["scanner", "combined"]),
    ]
    assert comp["shared_reported_issues"] == 3
    assert comp["unique_reported_issues"] == {"scanner": 1, "llm": 0, "combined": 0}
    s = comp["summaries"]
    assert (s["scanner"]["reported_count"], s["llm"]["reported_count"], s["combined"]["reported_count"]) == (3, 2, 3)
    assert s["llm"]["by_status"] == {"confirmed": 1, "uncertain": 1, "dismissed": 1}


def test_comparison_excludes_failed_run_and_flags_snapshot_mismatch():
    runs = demo_three_modes(llm_status="failed")
    comp = compare_runs(runs)
    assert all("llm" not in c["modes"] for c in comp["clusters"])
    assert comp["summaries"]["llm"]["finding_count"] is None
    assert comp["unique_reported_issues"] == {"scanner": 1, "llm": 0, "combined": 1}
    assert comp["shared_reported_issues"] == 2
    runs["combined"] = runs["combined"].model_copy(update={"snapshot": {"snapshot_id": "other", "content_hash": "x"}})
    assert compare_runs(runs)["same_snapshot"] is False


def test_comparison_line_tolerance_boundary():
    base = fnd(PT, "app/storage.py", 10, 13)
    near = make_run("llm", [fnd(PT, "app/storage.py", 16, 16, source=FindingSource.LLM_REVIEW)])
    far = make_run("llm", [fnd(PT, "app/storage.py", 17, 17, source=FindingSource.LLM_REVIEW)])
    assert len(compare_runs({"combined": make_run("combined", [base]), "llm": near})["clusters"]) == 1
    assert len(compare_runs({"combined": make_run("combined", [base]), "llm": far})["clusters"]) == 2
    other_cat = make_run("llm", [fnd(RAND, "app/storage.py", 12, 12, source=FindingSource.LLM_REVIEW)])
    assert len(compare_runs({"combined": make_run("combined", [base]), "llm": other_cat})["clusters"]) == 2


# --------------------------------------------------------------------------- 6. evaluation scoring


def demo_combined_result() -> RunResult:
    S = InvestigationStatus
    return make_run("combined", [
        fnd(IDOR, "app/routes_invoices.py", 15, 19),                    # -> demo#idor-view TP
        fnd(IDOR, "app/routes_invoices.py", 33, 34),                    # -> demo#idor-summary FP
        fnd(PT, "app/storage.py", 11, 11, status=S.UNCERTAIN),          # abstention; pt-attachment FN
        fnd(RAND, "app/tokens.py", 9),                                  # -> demo#rand-reset TP
        fnd(RAND, "app/forecast.py", 17, status=S.DISMISSED),           # rand-forecast TN
        fnd(PT, "app/storage.py", 60, 61, title="unmatched pt"),        # matches no instance -> unmatched FP
        fnd(Category.SQL_INJECTION, "app/db.py", 20, title="extra sql"),  # unlabeled category -> extra
    ])


def test_scoring_per_instance_and_per_category_on_demo_labels():
    res = demo_combined_result()
    score = score_case(demo_case(), res, 5)
    assert {r["instance_id"]: r["outcome"] for r in score["instances"]} == {
        "demo#idor-view": "TP", "demo#idor-v2": "TN", "demo#idor-summary": "FP",
        "demo#pt-attachment": "FN", "demo#pt-report": "TN", "demo#pt-template": "TN",
        "demo#rand-reset": "TP", "demo#rand-forecast": "TN"}
    by_title = {f.title: f.id for f in res.findings}
    assert score["unmatched_positive"] == [by_title["unmatched pt"]]
    assert score["extra_findings"] == [by_title["extra sql"]]
    assert score["abstentions"] == 1
    assert (score["evidence_valid"], score["evidence_total"]) == (0, 4)

    m = aggregate([score])
    # (TP, FP, TN, FN, unmatched, FP_including_unmatched, n_instances). The unmatched positive is a
    # path_traversal finding (storage.py:60-61, outside every labeled PT location), so it is charged to
    # path_traversal -- not to the case's first labeled category.
    pick = lambda c: (m[c]["TP"], m[c]["FP"], m[c]["TN"], m[c]["FN"], m[c]["unmatched_positive"],  # noqa: E731
                      m[c]["FP_including_unmatched"], m[c]["n_instances"])
    assert pick("missing_object_authorization") == (1, 1, 1, 0, 0, 1, 3)
    assert pick("path_traversal") == (0, 0, 2, 1, 1, 1, 3)
    assert pick("insecure_randomness") == (1, 0, 1, 0, 0, 0, 2)
    assert score["unmatched_categories"] == {by_title["unmatched pt"]: "path_traversal"}
    a = m["ALL"]
    assert (a["TP"], a["FP"], a["TN"], a["FN"], a["unmatched_positive"], a["FP_including_unmatched"]) == \
        (2, 1, 4, 1, 1, 2)
    assert a["precision"] == pytest.approx(0.5) and a["recall"] == pytest.approx(2 / 3)
    assert a["f1"] == pytest.approx(4 / 7)
    # IDOR: 1 TP / (1 TP + 1 FP) ; PT: 0 TP / (0 TP + 1 unmatched FP) = 0.0, recall 0/1, F1 undefined (p+r=0)
    idor, ptm, rnd = m["missing_object_authorization"], m["path_traversal"], m["insecure_randomness"]
    assert (idor["precision"], idor["recall"], idor["f1"]) == (0.5, 1.0, pytest.approx(2 / 3))
    assert (ptm["precision"], ptm["recall"], ptm["f1"]) == (0.0, 0.0, None)
    assert (rnd["precision"], rnd["recall"], rnd["f1"]) == (1.0, 1.0, 1.0)

    # secondary metric: uncertain counts as positive -> the PT abstention becomes a TP
    sec = aggregate([score_case(demo_case(), res, 5, uncertain_as_positive=True)])
    assert (sec["path_traversal"]["TP"], sec["path_traversal"]["FN"]) == (1, 0)
    assert (sec["ALL"]["TP"], sec["ALL"]["FN"]) == (3, 0)


def test_unmatched_positive_attributed_to_its_own_category():
    m = aggregate([score_case(demo_case(), demo_combined_result(), 5)])
    assert m["path_traversal"]["unmatched_positive"] == 1
    assert m["missing_object_authorization"]["unmatched_positive"] == 0
    assert m["insecure_randomness"]["unmatched_positive"] == 0
    # score dicts written before the fix (no "unmatched_categories") keep the old first-label fallback
    legacy = score_case(demo_case(), demo_combined_result(), 5)
    legacy.pop("unmatched_categories")
    old = aggregate([legacy])
    assert old["missing_object_authorization"]["unmatched_positive"] == 1
    assert old["path_traversal"]["unmatched_positive"] == 0
    assert old["ALL"]["unmatched_positive"] == m["ALL"]["unmatched_positive"] == 1


def test_scanner_mode_counts_every_finding_as_positive():
    S = InvestigationStatus
    res = make_run("scanner", [
        fnd(RAND, "app/forecast.py", 17, status=S.NOT_INVESTIGATED, source=FindingSource.BANDIT, rule="B311"),
        fnd(RAND, "app/tokens.py", 9, status=S.NOT_INVESTIGATED, source=FindingSource.BANDIT, rule="B311"),
    ])
    score = score_case(demo_case(), res, 5)
    outcomes = {r["instance_id"]: r["outcome"] for r in score["instances"] if r["category"] == "insecure_randomness"}
    assert outcomes == {"demo#rand-reset": "TP", "demo#rand-forecast": "FP"}
    assert score["abstentions"] == 0


def _oracle_results(dataset: dict, flag_safe: bool) -> list[dict]:
    tol = int(dataset["matching_tolerance_lines"])
    scores = []
    for case in dataset["cases"]:
        findings = []
        for inst in case["instances"]:
            loc = inst["locations"][0]
            status = InvestigationStatus.CONFIRMED if (inst["vulnerable"] or flag_safe) else InvestigationStatus.DISMISSED
            findings.append(fnd(Category(inst["category"]), loc["path"], loc["start_line"], loc["end_line"],
                                status=status))
        scores.append(score_case(case, make_run("combined", findings), tol))
    return scores


def test_scoring_on_development_labels_oracle_and_always_flag():
    ds = load_dataset(DEV / "ground_truth.json")
    assert ds["dataset"] == "development" and ds["matching_tolerance_lines"] == 5
    perfect = aggregate(_oracle_results(ds, flag_safe=False))
    assert {c: (v["TP"], v["FP"], v["TN"], v["FN"]) for c, v in perfect.items()} == {
        "missing_object_authorization": (2, 0, 2, 0), "path_traversal": (2, 0, 2, 0),
        "insecure_randomness": (1, 0, 1, 0), "ALL": (5, 0, 5, 0)}
    assert (perfect["ALL"]["precision"], perfect["ALL"]["recall"], perfect["ALL"]["f1"]) == (1.0, 1.0, 1.0)
    always = aggregate(_oracle_results(ds, flag_safe=True))
    assert {c: (v["TP"], v["FP"], v["TN"], v["FN"]) for c, v in always.items()} == {
        "missing_object_authorization": (2, 2, 0, 0), "path_traversal": (2, 2, 0, 0),
        "insecure_randomness": (1, 1, 0, 0), "ALL": (5, 5, 0, 0)}
    assert always["ALL"]["precision"] == 0.5 and always["ALL"]["recall"] == 1.0
