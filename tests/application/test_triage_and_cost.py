"""scripts/triage_and_cost.py on a synthetic run directory (no ground truth, no model)."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("triage_and_cost", ROOT / "scripts" / "triage_and_cost.py")
tc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tc)


def _rec(case, mode, outcome, usage):
    return {"case_id": case, "mode": mode, "repeat": 0, "status": "completed", "elapsed_s": 2.0, "usage": usage,
            "score": {"instances": [{"instance_id": f"{case}#1", "outcome": outcome}]}}


def test_triage_and_cost(tmp_path):
    zero = {"total_tokens": None, "llm_calls": 0, "cost_usd": 0.0, "cost_kind": "zero_local"}
    paid = {"prompt_tokens": 1_000_000, "completion_tokens": 0, "total_tokens": 1_000_000, "llm_calls": 3,
            "cost_usd": None, "cost_kind": "unknown"}
    recs = {"scanner": [_rec("s1", "scanner", "FP", zero), _rec("v1", "scanner", "TP", zero)],
            "combined": [_rec("s1", "combined", "TN", paid), _rec("v1", "combined", "FN", paid)]}
    (tmp_path / "records.json").write_text(json.dumps(recs))
    run = tmp_path / "runs" / "s1" / "combined-x"
    run.mkdir(parents=True)
    (run / "result.json").write_text(json.dumps({"findings": [
        {"source": "bandit", "status": "dismissed"}, {"source": "semgrep", "status": "confirmed"},
        {"source": "agent_discovery", "status": "confirmed"}]}))
    t = tc.triage(tmp_path)
    assert t["verdicts"] == {"dismissed": 1, "confirmed": 1}
    assert (t["scanner_fp"], t["cleared"], t["scanner_tp"], t["lost"]) == (1, 1, 1, 1)
    c = tc.cost(tmp_path)
    assert c["scanner"]["usd_total"] == 0 and abs(c["combined"]["usd_mean"] - 0.40) < 1e-9
    assert "ESTIMATE" in tc.report([tmp_path])
