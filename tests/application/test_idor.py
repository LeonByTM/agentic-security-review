"""SEC-009: missing object-level authorization — replay of recorded real-model investigations (offline)."""

import pytest

from security_agent.findings import InvestigationStatus

from ._recorded_replay import replay

CASES = {"idor_vuln_01": "confirmed", "idor_vuln_02_crossfile": "confirmed",
         "idor_safe_01": "dismissed", "idor_safe_02_crossfile": "dismissed"}


@pytest.mark.parametrize("case,expected", sorted(CASES.items()))
def test_recorded_idor_investigation_replays(case, expected, store):
    outcomes = replay(case, store)
    assert outcomes
    for inv, out, finding in outcomes:
        assert out.stop_reason in ("concluded", "concluded_at_budget"), out.stop_reason
        assert finding.status == InvestigationStatus(expected)
        assert finding.evidence, "conclusion must cite validated source lines"


def test_idor_distinguishes_authentication_from_authorization(store):
    """In the vulnerable cross-file case the route IS authenticated; the finding is about ownership."""
    for inv, out, finding in replay("idor_vuln_02_crossfile", store):
        text = (finding.rationale + " " + finding.title).lower()
        assert "authenticat" in text and any(w in text for w in ("owner", "ownership", "authoriz"))
