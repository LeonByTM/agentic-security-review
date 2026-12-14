"""UI-003: evaluation metrics view (controller functions + headless AppTest).

The synthetic evaluation output is produced by the REAL writer (`security_agent.evaluation.run_evaluation`)
on a tiny dataset in tmp_path, with `run_mode` replaced by scripted RunResults. No scanner, model or
network is used, so the output format the dashboard reads is exactly the one the runner writes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from security_agent import evaluation, pipeline
from security_agent.config import Settings
from security_agent.findings import Category, Finding, FindingSource, InvestigationStatus, RunResult, Usage
from security_agent.prompts import PROMPT_VERSION
from security_ui.controller import (EvaluationOutputError, find_evaluation_dirs, load_evaluation_output,
                                    metrics_table)

APP = str(Path(__file__).resolve().parents[2] / "security_ui" / "app.py")


def _dataset(tmp_path: Path) -> Path:
    root = tmp_path / "dataset"
    for case in ("case_v", "case_s"):
        (root / "cases" / case).mkdir(parents=True, exist_ok=True)
        (root / "cases" / case / "a.py").write_text("import os\nopen(os.path.join(BASE, name))\n")
    ds = {"schema_version": "1.0", "dataset": "synthetic-ui", "matching_tolerance_lines": 5, "cases": [
        {"case_id": "case_v", "path": "cases/case_v", "instances": [
            {"instance_id": "case_v#1", "category": "path_traversal", "vulnerable": True,
             "locations": [{"path": "a.py", "start_line": 2, "end_line": 2}]}]},
        {"case_id": "case_s", "path": "cases/case_s", "instances": [
            {"instance_id": "case_s#1", "category": "path_traversal", "vulnerable": False,
             "locations": [{"path": "a.py", "start_line": 2, "end_line": 2}]}]},
    ]}
    f = root / "ground_truth.json"
    f.write_text(json.dumps(ds))
    return f


def _scripted_run_mode(mock: bool):
    """llm on case_s fails on its first repeat; combined is uncertain on case_s (abstention)."""
    calls: dict[tuple, int] = {}

    def fake(snap, mode, settings, out_dir=None, **kw):
        case = Path(out_dir).name
        n = calls.get((case, mode), 0)
        calls[(case, mode)] = n + 1
        status, findings, usage = "completed", [], Usage()
        pt = dict(category=Category.PATH_TRAVERSAL, title="path traversal", path="a.py", start_line=2, end_line=2)
        if mode == "scanner":
            findings = [Finding(**pt, source=FindingSource.SEMGREP, rule_id="custom:open")]
            usage = Usage(cost_kind="zero_local", cost_usd=0.0)
        elif mode == "llm":
            usage = Usage(prompt_tokens=30, completion_tokens=10, total_tokens=40, llm_calls=1)
            if case == "case_v":
                findings = [Finding(**pt, source=FindingSource.LLM_REVIEW, status=InvestigationStatus.CONFIRMED)]
            elif n == 0:
                status = "failed"
        else:
            usage = Usage(prompt_tokens=40, completion_tokens=10, total_tokens=50, llm_calls=2)
            st = InvestigationStatus.CONFIRMED if case == "case_v" else InvestigationStatus.UNCERTAIN
            findings = [Finding(**pt, source=FindingSource.AGENT_DISCOVERY, status=st)]
        cfg = settings.public_dict()
        cfg["prompt_version"] = PROMPT_VERSION
        res = RunResult(run_id=f"{mode}-{case}-{n}", mode=mode, status=status, snapshot=snap.public_dict(),
                        started_at="t0", finished_at="t1", elapsed_s=1.5, config=cfg, findings=findings,
                        usage=usage, illustrative=mock and mode != "scanner")
        return pipeline._finish(res, out_dir)  # same per-run files as the real pipeline

    return fake


def _write_eval_output(tmp_path: Path, monkeypatch, mock: bool = True) -> Path:
    monkeypatch.setattr(evaluation, "run_mode", _scripted_run_mode(mock))
    if mock:
        settings = Settings.from_env(env={}, provider="mock")
    else:  # never contacted: run_mode is scripted
        settings = Settings.from_env(env={"LLM_PROVIDER": "openai_compatible", "MODEL_NAME": "local-model",
                                          "OPENAI_BASE_URL": "http://localhost:11434/v1"})
    summary = evaluation.run_evaluation(_dataset(tmp_path), ["scanner", "llm", "combined"], settings,
                                        tmp_path / ("results-mock" if mock else "results-local"), repeats=2,
                                        progress=lambda s: None, store=tmp_path / "store")
    return Path(summary["output_dir"])


@pytest.fixture
def eval_dir(tmp_path, monkeypatch):
    return _write_eval_output(tmp_path, monkeypatch, mock=True)


def test_runner_output_files_exist(eval_dir):
    assert {p.name for p in eval_dir.iterdir()} >= {"metrics.json", "records.json", "instances.csv", "report.md",
                                                   "runs"}


def test_load_evaluation_output_header_and_labels(eval_dir):
    v = load_evaluation_output(eval_dir)
    assert v["dataset"] == "synthetic-ui" and v["held_out"] is False
    assert v["provider"] == "mock" and v["model"] == "mock"
    assert v["prompt_versions"] == [PROMPT_VERSION]
    assert v["repeats"] == 2
    assert v["modes"] == ["scanner", "llm", "combined"]
    assert v["illustrative"] is True and v["illustrative_modes"] == ["llm", "combined"]
    assert v["cases"] == ["case_s", "case_v"] and v["scored_cases"] == ["case_s", "case_v"]
    assert v["report_md"].startswith("# Evaluation results") and v["instances_csv"].endswith("instances.csv")


def test_per_mode_rows(eval_dir):
    rows = {r["mode"]: r for r in load_evaluation_output(eval_dir)["mode_rows"]}
    a, b, c = rows["scanner"], rows["llm"], rows["combined"]
    assert (a["runs_total"], a["runs_scored"], a["runs_failed_or_blocked"], a["repeats_scored"]) == (2, 2, 0, 1)
    assert a["illustrative"] is False and a["tokens_total"] is None
    assert (b["runs_total"], b["runs_scored"], b["runs_failed_or_blocked"], b["repeats_scored"]) == (4, 3, 1, 2)
    assert b["tokens_total"] == 160 and b["elapsed_s_total"] == 6.0
    assert (c["runs_total"], c["runs_scored"], c["abstentions"], c["tokens_total"]) == (4, 4, 2, 200)
    assert c["f1_mean"] == 1.0 and c["f1_stdev"] == 0.0
    assert (c["evidence_valid"], c["evidence_total"]) == (0, 2)


def test_per_category_metrics_first_and_second_repeat(eval_dir):
    v = load_evaluation_output(eval_dir)
    r0 = {(r["mode"], r["category"]): r for r in metrics_table(v, 0)}
    pick = lambda r: (r["n"], r["TP"], r["FP"], r["TN"], r["FN"])  # noqa: E731
    sc = r0[("scanner", "path_traversal")]
    assert pick(sc) == (2, 1, 1, 0, 0)
    assert sc["precision"] == 0.5 and sc["recall"] == 1.0 and sc["f1"] == pytest.approx(2 / 3)
    assert sc["fp_rate"] == 1.0
    # llm repeat 0: case_s failed -> excluded from the denominator, not a negative
    assert pick(r0[("llm", "path_traversal")]) == (1, 1, 0, 0, 0)
    assert r0[("llm", "path_traversal")]["fp_rate"] is None  # no labeled safe instance scored
    cb = r0[("combined", "path_traversal")]
    assert pick(cb) == (2, 1, 0, 1, 0) and cb["fp_rate"] == 0.0 and cb["illustrative"] is True
    assert ("combined", "ALL") in r0
    assert all(r["category"] != "ALL" for r in metrics_table(v, 0, include_all=False))
    r1 = {(r["mode"], r["category"]): r for r in metrics_table(v, 1)}
    assert ("scanner", "path_traversal") not in r1  # mode A runs once
    assert pick(r1[("llm", "path_traversal")]) == (2, 1, 0, 1, 0)


def test_failed_runs_listed(eval_dir):
    failed = load_evaluation_output(eval_dir)["failed_runs"]
    assert [(f["mode"], f["case_id"], f["repeat"], f["status"]) for f in failed] == [("llm", "case_s", 0, "failed")]


def test_non_mock_output_has_no_illustrative_flag(tmp_path, monkeypatch):
    v = load_evaluation_output(_write_eval_output(tmp_path, monkeypatch, mock=False))
    assert v["provider"] == "openai_compatible" and v["model"] == "local-model"
    assert v["endpoint_host"] == "localhost"
    assert v["illustrative"] is False and v["illustrative_modes"] == []
    assert all(r["illustrative"] is False for r in v["category_rows"])


def test_invalid_directories_are_refused(tmp_path):
    with pytest.raises(EvaluationOutputError, match="no metrics.json"):
        load_evaluation_output(tmp_path)
    (tmp_path / "metrics.json").write_text("{not json")
    with pytest.raises(EvaluationOutputError, match="not valid JSON"):
        load_evaluation_output(tmp_path)
    (tmp_path / "metrics.json").write_text(json.dumps({"findings": []}))
    with pytest.raises(EvaluationOutputError, match="missing dataset/modes"):
        load_evaluation_output(tmp_path)


@pytest.mark.parametrize("mutate", [
    lambda m, r: m["modes"]["combined"].update(metrics_per_repeat=["x"]),
    lambda m, r: m["modes"]["combined"]["metrics_per_repeat"][0]["ALL"].update(FP=None),
    lambda m, r: m.update(config=["not", "a", "dict"]),
    lambda m, r: r["combined"][0].update(repeat="x"),
    lambda m, r: r["combined"][0].update(repeat=None),
])
def test_malformed_output_gives_clear_error_not_traceback(eval_dir, tmp_path, mutate):
    """Review finding: hand-edited/truncated output must raise EvaluationOutputError (shown in the UI)."""
    out = tmp_path / "bad"
    out.mkdir()
    metrics = json.loads((eval_dir / "metrics.json").read_text())
    records = json.loads((eval_dir / "records.json").read_text())
    mutate(metrics, records)
    (out / "metrics.json").write_text(json.dumps(metrics))
    (out / "records.json").write_text(json.dumps(records))
    with pytest.raises(EvaluationOutputError, match="unexpected shape"):
        load_evaluation_output(out)


def test_find_evaluation_dirs(eval_dir, tmp_path):
    assert find_evaluation_dirs([tmp_path / "results-mock"]) == [eval_dir.resolve()]
    assert find_evaluation_dirs([tmp_path / "does-not-exist"]) == []


# --------------------------------------------------------------------------- headless app


def test_app_metrics_view_headless(tmp_path, monkeypatch):
    st_testing = pytest.importorskip("streamlit.testing.v1")
    mock_dir = _write_eval_output(tmp_path, monkeypatch, mock=True)
    local_dir = _write_eval_output(tmp_path, monkeypatch, mock=False)
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    at = st_testing.AppTest.from_file(APP, default_timeout=300)
    at.run()
    assert not at.exception
    assert any(b.label.endswith("Load metrics") for b in at.button)

    at.text_input(key="eval_dir").set_value(str(mock_dir))
    at.button(key="eval_load").click().run()
    assert not at.exception
    assert any("ILLUSTRATIVE (mock)" in w.value for w in at.warning)
    header = " ".join(m.value for m in at.markdown)
    assert "synthetic\\-ui" in header and PROMPT_VERSION.replace(".", "\\.").replace("-", "\\-") in header
    assert "**repeats** 2" in header
    assert len(at.dataframe) >= 3  # per mode, per category, failed runs

    at.text_input(key="eval_dir").set_value(str(tmp_path / "nothing-here"))
    at.button(key="eval_load").click().run()
    assert not at.exception
    assert any("no metrics\\.json" in e.value for e in at.error)  # text is Markdown-escaped by esc()
    assert not any("ILLUSTRATIVE (mock)" in w.value for w in at.warning)

    at.text_input(key="eval_dir").set_value(str(local_dir))
    at.button(key="eval_load").click().run()
    assert not at.exception
    assert not any("ILLUSTRATIVE (mock)" in w.value for w in at.warning)
    assert "local\\-model" in " ".join(m.value for m in at.markdown)
