import copy

from devtools.tickets import (can_transition, eligible_for_execution, find_cycles, load_chapters, load_tickets,
                              progress, validate)


def test_repository_tickets_are_valid():
    tickets = load_tickets()
    rep = validate(tickets, load_chapters())
    assert rep.ok, rep.errors
    assert len(tickets) == 37
    assert len([t for t in tickets if not t["id"].startswith("UI-")]) == 34


def test_duplicate_and_missing_ids_detected():
    tickets = load_tickets()
    bad = copy.deepcopy(tickets) + [copy.deepcopy(tickets[0])]
    bad[-1]["_file"] = None
    bad[0]["dependencies"] = ["NOPE-999"]
    rep = validate(bad)
    assert any("duplicate" in e for e in rep.errors)
    assert any("missing dependency NOPE-999" in e for e in rep.errors)


def test_cycle_detected():
    assert find_cycles({"A": ["B"], "B": ["C"], "C": ["A"]})
    assert not find_cycles({"A": ["B"], "B": []})
    tickets = copy.deepcopy(load_tickets())
    by = {t["id"]: t for t in tickets}
    by["DEV-001"]["dependencies"] = ["DEV-002"]
    assert any("cycle" in e for e in validate(tickets).errors)


def test_required_cannot_depend_on_optional():
    tickets = copy.deepcopy(load_tickets())
    by = {t["id"]: t for t in tickets}
    by["SEC-012"]["dependencies"].append("SEC-011")
    assert any("depends on optional" in e for e in validate(tickets).errors)


def test_completed_requires_passed_verification_and_accepted_requires_authorization():
    tickets = copy.deepcopy(load_tickets())
    by = {t["id"]: t for t in tickets}
    by["SEC-003"]["workflow_status"] = "completed"
    by["SEC-003"]["verification"]["status"] = "incomplete"
    by["SEC-002"]["workflow_status"] = "accepted"
    by["SEC-002"]["authorization"]["state"] = "proposed"
    errs = validate(tickets).errors
    assert any("SEC-003" in e and "verification" in e for e in errs)
    assert any("SEC-002" in e and "authorization" in e for e in errs)


def test_lifecycle_transitions():
    assert can_transition("backlog", "ready")
    assert can_transition("review", "completed")
    assert not can_transition("backlog", "completed")
    assert not can_transition("accepted", "in_progress")
    assert can_transition("testing", "in_progress")  # failed test returns to implementation


def _starter_state(tickets):
    """Copy of the repository tickets reset to the starter state (nothing authorized, nothing done).

    Keeps these lifecycle tests independent of how far the real project has progressed.
    """
    tickets = copy.deepcopy(tickets)
    for t in tickets:
        t["authorization"]["state"] = "proposed"
        if t["workflow_status"] in ("accepted", "completed"):
            t["workflow_status"] = "review"
            t["verification"]["status"] = "passed"
    return tickets


def test_dry_run_eligibility_requires_authorization():
    real, _ = eligible_for_execution(load_tickets())
    assert all(t["authorization"]["state"] == "authorized" for t in real)
    tickets = _starter_state(load_tickets())
    eligible, reasons = eligible_for_execution(tickets)
    assert eligible == []  # nothing is owner-authorized in the starter
    by = {t["id"]: t for t in tickets}
    by["DEV-001"]["authorization"]["state"] = "authorized"
    eligible, _ = eligible_for_execution(tickets)
    assert [t["id"] for t in eligible] == ["DEV-001"]


def test_progress_does_not_count_unverified_work():
    p = progress(_starter_state(load_tickets()))
    assert p["verified_completed"] == 0 and p["accepted"] == 0
    assert p["verification_passed_not_yet_completed"] > 0
    real = load_tickets()
    pr = progress(real)
    assert pr["accepted"] == sum(1 for t in real if t["workflow_status"] == "accepted"
                                 and t["authorization"]["state"] == "authorized")
