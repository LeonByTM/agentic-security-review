import pytest
from pydantic import ValidationError

from security_agent.findings import Category, Finding, FindingSource, RunResult


def mk(**kw):
    base = dict(category=Category.IDOR, title="Missing check", path="app/x.py", start_line=3, end_line=5,
                source=FindingSource.AGENT_DISCOVERY)
    base.update(kw)
    return Finding(**base)


def test_valid_finding_gets_stable_id_and_cwe():
    a, b = mk(), mk()
    assert a.id == b.id and a.id.startswith("F-")
    assert a.cwe == "CWE-639"


@pytest.mark.parametrize("path", ["/abs/x.py", "../x.py", "a/../../x.py", "C:/x.py", "a/<script>.py"])
def test_malformed_paths_rejected(path):
    with pytest.raises(ValidationError):
        mk(path=path)


def test_invalid_line_range_rejected():
    with pytest.raises(ValidationError):
        mk(start_line=10, end_line=2)
    with pytest.raises(ValidationError):
        mk(start_line=0, end_line=1)


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        mk(made_up_field=1)


def test_failed_run_has_no_finding_count():
    r = RunResult(run_id="x", mode="llm", status="failed", snapshot={}, started_at="", finished_at="",
                  elapsed_s=0, config={})
    assert r.finding_count is None
    r2 = r.model_copy(update={"status": "completed"})
    assert r2.finding_count == 0
