"""SEC-010: cross-file path traversal — replay of recorded real-model investigations (offline)."""

import pytest

from security_agent.findings import InvestigationStatus

from ._recorded_replay import replay

CASES = {"pt_vuln_01": "confirmed", "pt_vuln_02_crossfile": "confirmed",
         "pt_safe_01": "dismissed", "pt_safe_02_crossfile": "dismissed"}


@pytest.mark.parametrize("case,expected", sorted(CASES.items()))
def test_recorded_path_traversal_investigation_replays(case, expected, store):
    outcomes = replay(case, store)
    assert outcomes
    for inv, out, finding in outcomes:
        assert out.stop_reason in ("concluded", "concluded_at_budget"), out.stop_reason
        assert finding.status == InvestigationStatus(expected)
        assert finding.evidence


def test_cross_file_trace_spans_at_least_two_files(store):
    """SEC-010 AC: the vulnerable cross-file case is traced across >= 2 files (validated evidence)."""
    for inv, out, finding in replay("pt_vuln_02_crossfile", store):
        assert len({e.path for e in finding.evidence}) >= 2
