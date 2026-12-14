from security_agent.evaluation import prf, score_case
from security_agent.findings import Category, Finding, FindingSource, InvestigationStatus, RunResult
from security_agent.github.pr import added_lines_from_patch, build_review_preview


def test_prf_zero_denominators():
    assert prf(0, 0, 0) == {"precision": None, "recall": None, "f1": None}
    assert prf(0, 0, 3)["recall"] == 0.0 and prf(0, 0, 3)["f1"] is None
    r = prf(2, 1, 1)
    assert abs(r["precision"] - 2 / 3) < 1e-9 and abs(r["f1"] - 2 / 3) < 1e-9


CASE = {"case_id": "c", "instances": [
    {"instance_id": "v", "category": "path_traversal", "vulnerable": True,
     "locations": [{"path": "a.py", "start_line": 10, "end_line": 13}]},
    {"instance_id": "s", "category": "path_traversal", "vulnerable": False,
     "locations": [{"path": "a.py", "start_line": 16, "end_line": 21}]}]}


def run(mode, findings):
    return RunResult(run_id="r", mode=mode, status="completed", snapshot={}, started_at="", finished_at="",
                     elapsed_s=0, config={}, findings=findings)


def f(line, status=InvestigationStatus.CONFIRMED, cat=Category.PATH_TRAVERSAL):
    return Finding(category=cat, title="test finding", path="a.py", start_line=line, end_line=line,
                   source=FindingSource.AGENT_DISCOVERY, status=status)


def test_score_case_tp_tn_and_exact_overlap_preferred():
    s = score_case(CASE, run("combined", [f(12)]), tol=5)
    assert {r["instance_id"]: r["outcome"] for r in s["instances"]} == {"v": "TP", "s": "TN"}


def test_uncertain_is_abstention_not_positive():
    s = score_case(CASE, run("combined", [f(12, InvestigationStatus.UNCERTAIN)]), tol=5)
    assert {r["outcome"] for r in s["instances"]} == {"FN", "TN"} and s["abstentions"] == 1
    s2 = score_case(CASE, run("combined", [f(12, InvestigationStatus.UNCERTAIN)]), tol=5, uncertain_as_positive=True)
    assert s2["instances"][0]["outcome"] == "TP"


def test_scanner_findings_always_positive_and_unmatched_counted():
    s = score_case(CASE, run("scanner", [f(18, InvestigationStatus.NOT_INVESTIGATED), f(80)]), tol=5)
    assert {r["instance_id"]: r["outcome"] for r in s["instances"]} == {"v": "FN", "s": "FP"}
    assert len(s["unmatched_positive"]) == 1


def test_patch_line_parsing():
    patch = "@@ -1,2 +1,3 @@\n line1\n-old\n+new\n+new2\n@@ -10 +11,2 @@\n ctx\n+x"
    assert added_lines_from_patch(patch) == {1, 2, 3, 11, 12}


def test_review_preview_inline_vs_summary_and_never_published():
    res = run("combined", [f(12), f(50)])
    prev = build_review_preview(res, "abc123", {"a.py": {12}})
    assert prev["published"] is False
    assert [c["line"] for c in prev["payload"]["comments"]] == [12]
    assert len(prev["summary_only"]) == 1 and prev["payload"]["commit_id"] == "abc123"
