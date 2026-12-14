"""scripts/stats.py (protocol decision D5): Wilson intervals and exact McNemar on instances.csv."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("stats_script", ROOT / "scripts" / "stats.py")
stats = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stats)


def test_wilson_known_values():
    lo, hi = stats.wilson(10, 20)
    assert lo == pytest.approx(0.2993, abs=1e-4) and hi == pytest.approx(0.7007, abs=1e-4)
    lo, hi = stats.wilson(0, 20)
    assert lo == 0.0 and hi == pytest.approx(0.1611, abs=1e-4)
    assert stats.wilson(20, 20)[1] == 1.0 and stats.wilson(0, 0) is None


def test_mcnemar_exact_known_values():
    assert stats.mcnemar_exact(1, 6) == pytest.approx(0.125)
    assert stats.mcnemar_exact(0, 9) == pytest.approx(2 / 2 ** 9)
    assert stats.mcnemar_exact(0, 0) == 1.0 and stats.mcnemar_exact(5, 5) == 1.0


def test_report_from_instances_csv(tmp_path):
    rows = ["mode,repeat,case_id,instance_id,category,vulnerable,outcome,run_status"]
    outcomes = {"scanner": ["FN", "FN", "TN", "FP"], "combined": ["TP", "TP", "TN", "TN"]}
    for mode, outs in outcomes.items():
        for i, o in enumerate(outs):
            rows.append(f"{mode},0,c{i},c{i}#1,path_traversal,{o in ('TP', 'FN')},{o},completed")
    rows.append("combined,1,c0,c0#1,path_traversal,True,FN,completed")  # other repeat: ignored
    (tmp_path / "instances.csv").write_text("\n".join(rows) + "\n")
    text = stats.report(tmp_path, 0)
    assert "| C agent | ALL | 2 | 0 | 2 | 0 | 1.00" in text
    assert "| A scanners | ALL | 0 | 1 | 1 | 2 | 0.00" in text
    assert "| A scanners vs C agent | 4 | 1 | 0 | 3 | 0 |" in text


_spec2 = importlib.util.spec_from_file_location("sample_script", ROOT / "scripts" / "sample_explanations.py")
sample = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(sample)


def _fake_output(tmp_path):
    import json
    records = {}
    for mode in ("llm", "combined", "scanner"):
        records[mode] = []
        for i in range(12):
            for rep in (0, 1):
                run_id = f"{mode}-{i}-{rep}"
                records[mode].append({"case_id": f"c{i}", "run_id": run_id, "repeat": rep, "score": {}})
                d = tmp_path / "runs" / f"c{i}" / run_id
                d.mkdir(parents=True)
                f = {"id": f"F-{mode}{i}{rep}", "status": "confirmed" if i % 4 else "uncertain", "path": "a.py",
                     "start_line": 1, "end_line": 2, "category": "path_traversal", "title": f"T {mode}",
                     "rationale": "why", "evidence": []}
                (d / "result.json").write_text(json.dumps({"findings": [f]}))
    (tmp_path / "records.json").write_text(json.dumps(records))
    return tmp_path


def test_sample_is_seeded_blinded_and_confirmed_only(tmp_path):
    import json
    out = _fake_output(tmp_path / "out")
    s1 = sample.draw(out, seed=7, per_mode=5, repeat=0)
    s2 = sample.draw(out, seed=7, per_mode=5, repeat=0)
    assert [x["finding"]["id"] for x in s1] == [x["finding"]["id"] for x in s2]  # reproducible
    assert sorted(x["mode"] for x in s1) == ["combined"] * 5 + ["llm"] * 5      # no scanner mode
    assert all(x["finding"]["status"] == "confirmed" and x["finding"]["id"].endswith("0") for x in s1)  # repeat 0
    sample.write(s1, tmp_path / "rating", 7, out, 0)
    sheet = (tmp_path / "rating" / "rating_sheet.md").read_text()
    assert "llm-" not in sheet and "combined-" not in sheet and "F-" not in sheet
    key = json.loads((tmp_path / "rating" / "rating_key.json").read_text())
    assert key["seed"] == 7 and len(key["items"]) == 10
