"""Runs the REAL Bandit and Semgrep executables (no network needed when the local stock
rule checkout exists; otherwise Semgrep needs the registry). Skipped if tools are missing."""

import pytest

from security_agent import pipeline
from tests.conftest import has_tool

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not (has_tool("bandit") and has_tool("semgrep")), reason="scanners not installed")
def test_scanner_mode_on_demo_app(demo_snapshot, mock_settings, tmp_path):
    pipeline.clear_scan_cache()
    res = pipeline.run_mode(demo_snapshot, "scanner", mock_settings, tmp_path)
    bandit = [s for s in res.scanners if s.tool == "bandit"][0]
    assert bandit.ok, bandit.error
    assert bandit.version and bandit.version.startswith("bandit")
    assert res.status in ("completed", "partial")
    # Semgrep must actually run: a missing semgrep-core (e.g. no wheel for the platform) must fail here.
    semgrep = {s.label: s for s in res.scanners if s.tool == "semgrep"}
    assert "custom" in semgrep, [(s.tool, s.label) for s in res.scanners]
    assert semgrep["custom"].ok, semgrep["custom"].error
    assert semgrep["custom"].raw_result_count >= 1  # project rule hits the demo app's file download
    # Bandit's B311 is expected to flag the random module usage in tokens.py
    assert any(f.rule_id == "B311" and f.path == "app/tokens.py" for f in res.findings)
    for f in res.findings:
        assert f.evidence and f.evidence_status.value == "valid"
