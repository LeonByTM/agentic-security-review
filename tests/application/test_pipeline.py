from security_agent import pipeline
from security_agent.findings import ScannerRun
from security_agent.config import Settings


def fake_scanners_ok(snapshot, settings, raw_dir=None):
    return [ScannerRun(tool="bandit", ok=True), ScannerRun(tool="semgrep", label="stock", ok=True)], [], []


def fake_scanners_fail(snapshot, settings, raw_dir=None):
    return [ScannerRun(tool="bandit", ok=False, error="boom"),
            ScannerRun(tool="semgrep", label="stock", ok=False, error="boom")], [], []


def test_comparison_uses_one_snapshot(monkeypatch, demo_snapshot, mock_settings, tmp_path):
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", fake_scanners_ok)
    out = pipeline.run_comparison(demo_snapshot, mock_settings, tmp_path)
    ids = {r.snapshot["snapshot_id"] for r in out["results"].values()}
    assert ids == {demo_snapshot.snapshot_id}
    assert out["comparison"]["same_snapshot"] is True
    assert out["results"]["combined"].illustrative is True
    assert (tmp_path / out["results"]["scanner"].run_id / "result.json").exists()
    assert "MOCK" in out["results"]["llm"].status_detail


def test_failed_scanners_not_reported_as_zero(monkeypatch, demo_snapshot, mock_settings):
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", fake_scanners_fail)
    res = pipeline.run_mode(demo_snapshot, "scanner", mock_settings)
    assert res.status == "failed" and res.finding_count is None
    from security_agent.compare import compare_runs

    summary = compare_runs({"scanner": res})["summaries"]["scanner"]
    assert summary["finding_count"] is None and summary["reported_count"] is None


def test_blocked_model_is_blocked_not_empty(demo_snapshot):
    pipeline.clear_scan_cache()
    st = Settings.from_env(env={"LLM_PROVIDER": "openai_compatible", "MODEL_NAME": "gpt-x", "OPENAI_API_KEY": "k"})
    res = pipeline.run_mode(demo_snapshot, "llm", st)
    assert res.status == "blocked" and res.finding_count is None and "ALLOW_PAID_API" in res.status_detail


def test_partial_scanners_marked_partial(monkeypatch, demo_snapshot, mock_settings):
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", lambda s, st, r=None: (
        [ScannerRun(tool="bandit", ok=True), ScannerRun(tool="semgrep", label="stock", ok=False, error="x")], [], []))
    res = pipeline.run_mode(demo_snapshot, "scanner", mock_settings)
    assert res.status == "partial" and res.finding_count == 0


def test_combined_mock_investigates_discovered_candidates(monkeypatch, demo_snapshot, mock_settings):
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", fake_scanners_ok)
    res = pipeline.run_mode(demo_snapshot, "combined", mock_settings)
    assert res.coverage.candidates_total >= 5
    assert res.coverage.candidates_investigated == min(res.coverage.candidates_total, mock_settings.limits.max_candidates)
    # mock never confirms anything
    assert all(f.status.value != "confirmed" for f in res.findings)
    assert res.usage.cost_kind == "zero_mock"
