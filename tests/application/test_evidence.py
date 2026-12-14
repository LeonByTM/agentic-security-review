from security_agent.evidence import check_evidence, validate_finding
from security_agent.findings import (Category, Evidence, EvidenceStatus, Finding, FindingSource,
                                     InvestigationStatus)


def ev(path, a, b, quote):
    return Evidence(path=path, start_line=a, end_line=b, quote=quote)


def test_exact_quote_accepted(demo_snapshot):
    ok, _ = check_evidence(demo_snapshot.path, ev("app/storage.py", 11, 11,
                           "path = os.path.normpath(os.path.join(ATTACHMENT_DIR, filename))"))
    assert ok


def test_quote_with_line_prefix_and_whitespace_accepted(demo_snapshot):
    ok, _ = check_evidence(demo_snapshot.path, ev("app/storage.py", 11, 12,
                           "11:     path = os.path.normpath(os.path.join(ATTACHMENT_DIR,  filename))\n12:     with open(path, \"rb\") as handle:"))
    assert ok


def test_fabricated_quote_rejected(demo_snapshot):
    ok, why = check_evidence(demo_snapshot.path, ev("app/storage.py", 11, 11, "os.system(user_input)"))
    assert not ok and "not found" in why


def test_quote_at_wrong_lines_rejected(demo_snapshot):
    ok, _ = check_evidence(demo_snapshot.path, ev("app/storage.py", 25, 26,
                           "path = os.path.normpath(os.path.join(ATTACHMENT_DIR, filename))"))
    assert not ok


def test_out_of_range_and_missing_file_rejected(demo_snapshot):
    assert not check_evidence(demo_snapshot.path, ev("app/storage.py", 900, 901, "x"))[0]
    assert not check_evidence(demo_snapshot.path, ev("app/nope.py", 1, 1, "x"))[0]


def test_confirmed_without_valid_evidence_is_downgraded(demo_snapshot):
    f = Finding(category=Category.PATH_TRAVERSAL, title="path traversal", path="app/storage.py", start_line=11, end_line=12,
                source=FindingSource.AGENT_DISCOVERY, status=InvestigationStatus.CONFIRMED,
                evidence=[ev("app/storage.py", 11, 11, "totally invented code")])
    out = validate_finding(demo_snapshot.path, f, set(demo_snapshot.files))
    assert out.status == InvestigationStatus.UNCERTAIN
    assert out.evidence == [] and out.evidence_status == EvidenceStatus.INVALID
    assert "downgraded" in out.limitations


def test_confirmed_with_valid_evidence_kept(demo_snapshot):
    f = Finding(category=Category.PATH_TRAVERSAL, title="path traversal", path="app/storage.py", start_line=11, end_line=12,
                source=FindingSource.AGENT_DISCOVERY, status=InvestigationStatus.CONFIRMED,
                evidence=[ev("app/storage.py", 12, 12, 'with open(path, "rb") as handle:')])
    out = validate_finding(demo_snapshot.path, f, set(demo_snapshot.files))
    assert out.status == InvestigationStatus.CONFIRMED and out.evidence_status == EvidenceStatus.VALID
    assert out.evidence[0].status == EvidenceStatus.VALID
