import json

from security_agent import pipeline
from security_agent.config import Settings
from security_agent.evaluation import run_evaluation
from security_agent.findings import ScannerRun


def test_runner_scores_all_modes_and_keeps_labels_out(monkeypatch, tmp_path):
    case = tmp_path / "ds" / "cases" / "c1"
    case.mkdir(parents=True)
    (case / "app.py").write_text("import random\n\ndef token():\n    return random.random()\n")
    ds = {"schema_version": "1.0", "dataset": "unit", "matching_tolerance_lines": 2, "cases": [
        {"case_id": "c1", "path": "cases/c1", "instances": [
            {"instance_id": "c1#1", "category": "insecure_randomness", "vulnerable": True,
             "locations": [{"path": "app.py", "start_line": 3, "end_line": 4}], "rationale": "r"}]}]}
    ds_file = tmp_path / "ds" / "ground_truth.json"
    ds_file.write_text(json.dumps(ds))
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", lambda s, st, r=None: ([ScannerRun(tool="bandit", ok=True)], [], []))
    summary = run_evaluation(ds_file, ["scanner", "llm", "combined"], Settings.from_env(env={}), tmp_path / "out",
                             repeats=2, progress=lambda m: None, store=tmp_path / "store")
    assert summary["modes"]["scanner"]["runs_total"] == 1
    assert summary["modes"]["llm"]["runs_total"] == 2 and summary["modes"]["llm"]["illustrative"] is True
    assert summary["modes"]["scanner"]["metrics_per_repeat"][0]["ALL"]["FN"] == 1
    records = json.loads((tmp_path / "out").glob("eval-unit-*/records.json").__next__().read_text())
    snaps = {r["snapshot_id"] for m in records.values() for r in m}
    assert len(snaps) == 1  # all modes on the same snapshot
    # the case snapshot contains only the case directory, never the labels file
    from security_agent.snapshot import Snapshot
    import glob
    metas = glob.glob(str(tmp_path / "store" / "*" / "snapshot.json"))
    assert metas
    for m in metas:
        s = Snapshot.load(m)
        if s.snapshot_id in snaps:
            assert s.files == ["app.py"]
