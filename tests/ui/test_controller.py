import json

import pytest

from security_agent import pipeline
from security_agent.config import Settings
from security_agent.findings import ScannerRun
from security_agent.patch_verify import PatchVerification
from security_agent.remediation import PatchProposal
from security_ui import controller
from security_ui.controller import DashboardSession, fix_checklist


@pytest.fixture
def sess(tmp_path, monkeypatch):
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners",
                        lambda s, st, r=None: ([ScannerRun(tool="bandit", ok=True, version="bandit test")], [], []))
    return DashboardSession(settings=Settings.from_env(env={}), store=tmp_path / "store", out_dir=tmp_path / "out")


def test_run_requires_snapshot(sess):
    with pytest.raises(RuntimeError):
        sess.run("scanner")
    assert sess.mode_card("scanner")["state"] == "not_run"


def test_all_modes_share_one_snapshot_and_export(sess):
    snap = sess.pull("demo")
    sess.run_all()
    assert set(sess.current_results()) == {"scanner", "llm", "combined"}
    assert {r.snapshot["snapshot_id"] for r in sess.current_results().values()} == {snap.snapshot_id}
    comp = sess.comparison()
    assert comp["same_snapshot"] is True
    data = json.loads(sess.export_json())
    assert data["snapshot"]["snapshot_id"] == snap.snapshot_id
    assert "Three-mode comparison" in sess.export_markdown()
    assert sess.export_csv().startswith("mode,")
    assert sess.mode_card("llm")["illustrative"] is True  # mock is labeled


def test_benchmark_only_for_labeled_snapshot(sess, tmp_path):
    sess.pull("demo")
    sess.run("scanner")
    bm = sess.benchmark()
    assert bm and bm["case_id"] == "demo_invoice_app" and "scanner" in bm["modes"]
    other = tmp_path / "plain"
    other.mkdir()
    (other / "x.py").write_text("print(1)\n")
    sess.pull("local", str(other))
    assert sess.benchmark() is None


def test_new_snapshot_clears_results(sess, tmp_path):
    sess.pull("demo")
    sess.run("scanner")
    other = tmp_path / "plain"
    other.mkdir()
    (other / "x.py").write_text("print(1)\n")
    sess.pull("local", str(other))
    assert sess.current_results() == {} and sess.comparison() is None


def test_blocked_mode_is_visible_not_zero(tmp_path, monkeypatch):
    pipeline.clear_scan_cache()
    s = DashboardSession(settings=Settings.from_env(env={"LLM_PROVIDER": "openai_compatible", "MODEL_NAME": "gpt-x",
                                                         "OPENAI_API_KEY": "k"}),
                         store=tmp_path / "s", out_dir=tmp_path / "o")
    s.pull("demo")
    s.run("combined")
    card = s.mode_card("combined")
    assert card["state"] == "blocked" and card["finding_count"] is None


def test_crash_is_error_state(sess, monkeypatch):
    sess.pull("demo")
    import security_ui.controller as c

    monkeypatch.setattr(c, "run_mode", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        sess.run("scanner")
    assert sess.mode_card("scanner")["state"] == "error"


def test_unapproved_github_refused(sess, monkeypatch):
    monkeypatch.delenv("APPROVED_GITHUB_REPOS", raising=False)
    from security_agent.snapshot import IntakeError

    with pytest.raises(IntakeError):
        sess.pull("github", "https://github.com/someone/repo")


def test_pr_preview_is_strict_and_never_publishable_for_mock(sess):
    """Dashboard uses the SEC-014 strict preview: mock output and local snapshots are never publishable."""
    sess.pull("demo")
    sess.run("combined")
    prev = sess.pr_preview("combined")
    assert prev["published"] is False and prev["publishable"] is False
    reasons = " ".join(prev["blocking_reasons"])
    assert "mock" in reasons and "no PR changed-file scope" in reasons
    assert prev["payload"]["event"] == "COMMENT" and prev["payload"]["comments"] == []


def test_fix_checklist_says_what_ran_and_what_did_not():
    checks = {"applies_and_parses": True,
              "rescan": {"reported_before": False, "still_reported": [], "new_warnings": []},
              "regression_test": {"original_exit": 1, "patched_exit": 0}}
    rows = {name: (icon, result) for icon, name, result in
            fix_checklist(PatchVerification("x", "verified", "ok", checks))}
    assert rows["Scanners re-run"][0] == "➖" and "never reported" in rows["Scanners re-run"][1]
    assert rows["Existing tests"] == ("➖", "none found or not run")
    assert rows["New test for this bug"][0] == "✅"
    checks["rescan"] = {"reported_before": True, "still_reported": ["B602 in a.py"], "new_warnings": []}
    rows = fix_checklist(PatchVerification("x", "failed", "after the patch", checks))
    assert ("❌", "Scanners re-run", "still reported: B602 in a.py") in rows


def test_fix_is_checked_with_a_scanner_rerun_and_cleared_with_new_results(sess, monkeypatch):
    seen = {}

    def fake(f, root, backend, scanner_check=None):
        seen["check"] = scanner_check
        return PatchProposal(f, "not_eligible", reason="no"), None

    monkeypatch.setattr(controller, "fix_and_verify", fake)
    sess.pull("demo")
    monkeypatch.setattr(sess, "find", lambda mode, fid: fid)
    sess.fix("combined", "f1")
    assert callable(seen["check"]) and ("combined", "f1") in sess.fixes
    sess.run("combined")
    assert sess.fixes == {}


def test_findings_view_has_no_duplicate_ids(sess):
    from types import SimpleNamespace as NS

    def fnd(fid, status, title):
        return NS(id=fid, status=NS(value=status), title=title)

    results = {"combined": NS(findings=[fnd("F-1", "dismissed", "a"), fnd("F-1", "confirmed", "b"), fnd("F-2", "confirmed", "c")]),
               "llm": NS(findings=[fnd("F-1", "confirmed", "d")])}
    sess.current_results = lambda: results
    got = sess.all_findings()
    assert [(m, f.id) for m, f in got] == [("combined", "F-1"), ("combined", "F-2"), ("llm", "F-1")]
    assert next(f for m, f in got if m == "combined" and f.id == "F-1").title == "b"  # the confirmed one is kept
    assert sess.find("combined", "F-1").title == "b"


def test_slide_summary_matches_the_saved_evaluation_results():
    try:
        found, alarms = controller.slide_summary()
    except controller.EvaluationOutputError:  # the saved runs' metrics.json files are git-ignored: absent in CI
        pytest.skip("saved evaluation runs are not in the repository (evaluation/results/* is git-ignored)")
    mine = next(r for r in found if r["Test set"] == "My benchmark")
    assert (mine["A · Scanners"], mine["B · LLM alone"], mine["C · Agent"]) == ("0 of 20", "12 of 20", "6 of 20")
    mine_fa = next(r for r in alarms if r["Test set"] == "My benchmark")
    assert (mine_fa["A · Scanners"], mine_fa["B · LLM alone"], mine_fa["C · Agent"]) == ("1 of 24", "4 of 24", "0 of 24")


def test_pygoat_set_scores_like_the_evaluation(tmp_path):
    """A whole set pinned under neutral names is scored with the labels (scanner mode is deterministic)."""
    import hashlib
    import shutil
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "evaluation" / "external_pygoat"
    dest, names = tmp_path / "set", {}
    for case in sorted(d for d in (root / "cases").iterdir() if d.is_dir()):
        neutral = "c_" + hashlib.sha256(case.name.encode()).hexdigest()[:6]
        shutil.copytree(case, dest / neutral, ignore=shutil.ignore_patterns("__pycache__"))
        names[neutral] = case.name
    pipeline.clear_scan_cache()  # real scanners here: the shared `sess` fixture stubs them out
    sess = DashboardSession(settings=Settings.from_env(env={}), store=tmp_path / "store", out_dir=tmp_path / "out")
    sess.register_labeled_set(dest, root, names)
    sess.pull("local", str(dest))
    sess.run("scanner")
    assert controller.bug_counts(sess.benchmark(), "scanner") == {"found": 7, "bugs": 8, "false_alarms": 2, "safe": 8}
    assert controller.bug_counts(None, "scanner") is None
