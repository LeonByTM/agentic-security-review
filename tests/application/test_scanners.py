import json
import subprocess
from types import SimpleNamespace

from security_agent import scanners
from security_agent.findings import Category, Finding, FindingSource


def fake_run_factory(stdout, returncode=1):
    def fake_run(cmd, **kw):
        if "--version" in cmd:
            return SimpleNamespace(stdout="tool 1.0\n", stderr="", returncode=0)
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)
    return fake_run


def test_bandit_normalization(monkeypatch, demo_snapshot, mock_settings, tmp_path):
    root = str(demo_snapshot.path)
    out = {"results": [{"filename": f"{root}/app/tokens.py", "test_id": "B311", "test_name": "blacklist",
                        "issue_text": "random", "line_number": 9, "line_range": [9],
                        "issue_severity": "LOW", "issue_confidence": "HIGH", "issue_cwe": {"id": 330}}],
           "errors": [], "metrics": {}}
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/bin/" + n)
    monkeypatch.setattr(scanners.subprocess, "run", fake_run_factory(json.dumps(out)))
    run, findings = scanners.run_bandit(demo_snapshot, mock_settings, tmp_path)
    assert run.ok and run.raw_result_count == 1
    f = findings[0]
    assert f.path == "app/tokens.py" and f.category == Category.INSECURE_RANDOMNESS and f.cwe == "CWE-330"
    assert (tmp_path / "bandit.json").exists()


def test_bandit_malformed_output_is_tool_error(monkeypatch, demo_snapshot, mock_settings):
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/bin/" + n)
    monkeypatch.setattr(scanners.subprocess, "run", fake_run_factory("not json", 1))
    run, findings = scanners.run_bandit(demo_snapshot, mock_settings, None)
    assert run.ok is False and "unparseable" in run.error and findings == []


def test_bandit_crash_exit_code_is_tool_error(monkeypatch, demo_snapshot, mock_settings):
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/bin/" + n)
    monkeypatch.setattr(scanners.subprocess, "run", fake_run_factory('{"results": []}', 2))
    run, _ = scanners.run_bandit(demo_snapshot, mock_settings, None)
    assert run.ok is False


def test_scanner_timeout_is_tool_error(monkeypatch, demo_snapshot, mock_settings):
    def boom(cmd, **kw):
        if "--version" in cmd:
            return SimpleNamespace(stdout="v", stderr="", returncode=0)
        raise subprocess.TimeoutExpired(cmd, 1)
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/bin/" + n)
    monkeypatch.setattr(scanners.subprocess, "run", boom)
    run, _ = scanners.run_bandit(demo_snapshot, mock_settings, None)
    assert run.ok is False and run.error == "timeout"
    runs, _ = scanners.run_semgrep(demo_snapshot, mock_settings, None)
    assert runs and all(not r.ok and r.error == "timeout" for r in runs)


def test_missing_scanner_is_error_not_empty(monkeypatch, demo_snapshot, mock_settings):
    monkeypatch.setattr(scanners, "_tool_path", lambda n: None)
    run, findings = scanners.run_bandit(demo_snapshot, mock_settings, None)
    assert not run.ok and "not found" in run.error


def test_semgrep_normalization_and_custom_label(monkeypatch, demo_snapshot, mock_settings):
    root = str(demo_snapshot.path)
    out = {"results": [{"check_id": "x.security_agent.rules.random-used-for-token", "path": f"{root}/app/tokens.py",
                        "start": {"line": 9}, "end": {"line": 9},
                        "extra": {"severity": "WARNING", "message": "m", "metadata": {"cwe": ["CWE-330: x"]}}}],
           "errors": [], "paths": {"scanned": ["a"]}}
    monkeypatch.setattr(scanners, "_tool_path", lambda n: "/bin/" + n)
    monkeypatch.setattr(scanners.subprocess, "run", fake_run_factory(json.dumps(out), 0))
    runs, findings = scanners.run_semgrep(demo_snapshot, mock_settings, None)
    assert all(r.ok for r in runs)
    custom = [f for f in findings if f.rule_id.startswith("custom:")]
    assert custom and custom[0].category == Category.INSECURE_RANDOMNESS


def test_deduplicate_merges_overlapping_same_category():
    a = Finding(category=Category.INSECURE_RANDOMNESS, title="B311", path="t.py", start_line=9, end_line=9,
                source=FindingSource.BANDIT, rule_id="B311")
    b = Finding(category=Category.INSECURE_RANDOMNESS, title="rand", path="t.py", start_line=10, end_line=10,
                source=FindingSource.SEMGREP, rule_id="custom:random-used-for-token")
    c = Finding(category=Category.SQL_INJECTION, title="sql", path="t.py", start_line=9, end_line=9,
                source=FindingSource.SEMGREP, rule_id="s")
    out = scanners.deduplicate([a, b, c])
    assert len(out) == 2
    merged = [f for f in out if f.category == Category.INSECURE_RANDOMNESS][0]
    assert merged.also_reported_by == ["semgrep:custom:random-used-for-token"]


def test_scanner_env_strips_credentials(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-x")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_x")
    env = scanners._scanner_env()
    assert "OPENAI_API_KEY" not in env and "GITHUB_TOKEN" not in env
    assert env["SEMGREP_SEND_METRICS"] == "off"
