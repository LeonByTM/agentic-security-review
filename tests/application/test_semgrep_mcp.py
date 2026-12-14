"""Optional Semgrep-via-MCP path (D-004 note): same rules and findings as the CLI path, safe fallback."""

from dataclasses import replace
from pathlib import Path

import pytest

from security_agent import scanners, semgrep_mcp
from security_agent.config import Settings
from security_agent.findings import ScannerRun
from security_agent.snapshot import snapshot_local

ROOT = Path(__file__).resolve().parents[2]
RULE = """rules:
  - id: no-eval
    languages: [python]
    severity: ERROR
    message: eval of user input
    metadata: {cwe: ["CWE-95: Eval Injection"], confidence: HIGH}
    pattern: eval(...)
"""


@pytest.fixture
def snap(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "calc.py").write_text("def calc(x):\n    return eval(x)\n")
    (src / "README.md").write_text("not python")
    return snapshot_local(src, tmp_path / "store", Settings().limits)


@pytest.fixture
def rules(tmp_path):
    d = tmp_path / "rules" / "python" / "lang"
    d.mkdir(parents=True)
    (d / "eval.yaml").write_text(RULE)
    (d / "eval.test.yaml").write_text(RULE.replace("no-eval", "ignored-test-rule"))
    (d / "notes.txt").write_text("x")
    return tmp_path / "rules"


def test_default_settings_keep_the_cli_path_and_config_output_unchanged(monkeypatch, snap):
    called = {}
    monkeypatch.setattr(scanners, "run_semgrep_cli", lambda *a: called.setdefault("cli", True) and ([], []))
    scanners.run_semgrep(snap, Settings(), None)
    assert called == {"cli": True}
    assert "semgrep_via_mcp" not in Settings().public_dict()
    assert Settings.from_env({"SEMGREP_VIA_MCP": "true"}).public_dict()["semgrep_via_mcp"] is True


def test_merged_rules_use_cli_rule_id_prefix_and_skip_test_files(rules):
    import yaml
    text, n = semgrep_mcp.merged_rules_yaml([str(rules)])
    ids = [r["id"] for r in yaml.safe_load(text)["rules"]]
    assert n == 1 and len(ids) == 1
    assert ids[0].endswith("rules.python.lang.no-eval")  # CLI prefixes rule ids with the rule file's directory
    with pytest.raises(semgrep_mcp.McpUnavailable, match="registry"):
        semgrep_mcp.merged_rules_yaml(["p/python"])


def test_code_files_are_relative_python_only_and_skip_symlinks(snap):
    files = semgrep_mcp.code_files(snap, 200_000)
    assert files == [{"path": "pkg/calc.py", "content": "def calc(x):\n    return eval(x)\n"}]
    assert semgrep_mcp._mcp_path("/tmp/semgrep_scan_ab12/pkg/calc.py") == "pkg/calc.py"


def test_mcp_results_map_to_the_same_findings_and_ignore_the_rule_file(monkeypatch, snap, rules):
    prefix = semgrep_mcp._cli_prefix(rules / "python" / "lang" / "eval.yaml")
    fake = {"results": [
        {"check_id": f"{prefix}.no-eval", "path": "/tmp/semgrep_scan_x/pkg/calc.py",
         "start": {"line": 2}, "end": {"line": 2},
         "extra": {"severity": "ERROR", "message": "eval of user input",
                   "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "HIGH"}}},
        {"check_id": f"{prefix}.no-eval", "path": "/tmp/semgrep_scan_x/rule.yaml", "start": {"line": 9},
         "end": {"line": 9}, "extra": {}}], "errors": []}
    seen = {}

    def fake_scan(exe, rule_yaml, files, timeout_s):
        seen["files"], seen["rule"] = files, rule_yaml
        return fake

    monkeypatch.setattr(semgrep_mcp, "_scan_via_mcp", fake_scan)
    monkeypatch.setattr(semgrep_mcp, "_tool_path", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(semgrep_mcp, "_version", lambda cmd: "1.0")
    s = replace(Settings(), semgrep_via_mcp=True, semgrep_configs=(str(rules),), custom_semgrep_rules=False)
    runs, findings = scanners.run_semgrep(snap, s, None)
    assert [r.label for r in runs] == ["stock-mcp"] and runs[0].ok and runs[0].raw_result_count == 1
    assert "1 result(s) outside the sent files ignored" in runs[0].parse_errors[0]
    (f,) = findings
    assert (f.path, f.start_line, f.category.value, f.source.value) == ("pkg/calc.py", 2, "code_execution", "semgrep")
    assert f.rule_id.endswith("python.lang.no-eval") and "no-eval" in seen["rule"]
    assert [x["path"] for x in seen["files"]] == ["pkg/calc.py"]


def test_mcp_failure_falls_back_to_cli_and_says_why(monkeypatch, snap):
    def boom(*a):
        raise semgrep_mcp.McpUnavailable("server crashed")

    monkeypatch.setattr(semgrep_mcp, "_scan_via_mcp", boom)
    monkeypatch.setattr(semgrep_mcp, "_tool_path", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(semgrep_mcp, "_version", lambda cmd: "1.0")
    monkeypatch.setattr(semgrep_mcp, "merged_rules_yaml", lambda cfgs: ("rules: []", 1))
    calls = []

    def fake_cli(snapshot, settings, raw_dir):
        calls.append(settings.semgrep_via_mcp)
        return [ScannerRun(tool="semgrep", label="stock", ok=True)], []

    monkeypatch.setattr(semgrep_mcp, "run_semgrep_cli", fake_cli)
    runs, _ = scanners.run_semgrep(snap, replace(Settings(), semgrep_via_mcp=True, custom_semgrep_rules=False), None)
    assert calls == [False] and runs[0].ok
    assert "semgrep MCP path unavailable (server crashed); used the direct CLI instead" in runs[0].parse_errors[0]


@pytest.mark.integration
def test_real_semgrep_mcp_matches_cli_on_demo_app(tmp_path):
    s = Settings.from_env({"LLM_PROVIDER": "mock", "SEMGREP_CUSTOM_RULES": "false"})
    snap = snapshot_local(ROOT / "examples" / "demo_invoice_app", tmp_path / "store", s.limits)
    _, cli = scanners.run_semgrep(snap, s, None)
    runs, mcp = scanners.run_semgrep(snap, replace(s, semgrep_via_mcp=True), None)
    assert runs[0].label == "stock-mcp" and runs[0].ok, runs[0].parse_errors

    def key(f):
        return (f.rule_id, f.path, f.start_line, f.category.value)

    assert {key(f) for f in mcp} == {key(f) for f in cli}
