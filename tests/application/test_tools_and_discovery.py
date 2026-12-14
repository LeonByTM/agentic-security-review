from security_agent.code_index import CodeIndex
from security_agent.config import Limits
from security_agent.discovery import discover_candidates, merge_candidates
from security_agent.findings import Category
from security_agent.tools import InvestigationTools


def tools_for(snap, limits=None):
    return InvestigationTools(CodeIndex(snap), [], limits or Limits())


def test_read_file_range_bounded_and_numbered(demo_snapshot):
    t = tools_for(demo_snapshot, Limits(max_read_lines=3))
    r = t.call("read_file_range", {"path": "app/storage.py", "start_line": 10, "end_line": 50})
    assert r.ok and "10: def read_attachment" in r.output
    assert "13:" not in r.output  # bounded to 3 lines
    assert r.evidence_refs == ["app/storage.py:10-12"]


def test_tools_refuse_traversal_and_unknown(demo_snapshot):
    t = tools_for(demo_snapshot)
    for p in ("../../etc/passwd", "/etc/passwd", "app/../../x.py"):
        r = t.call("read_file_range", {"path": p, "start_line": 1, "end_line": 2})
        assert not r.ok and "error" in r.output
    assert not t.call("rm_rf", {}).ok
    assert not t.call("read_file_range", "not a dict").ok
    assert not t.call("read_file_range", {"path": "app/db.py", "start_line": "x"}).ok


def test_inspect_function_and_symbols(demo_snapshot):
    t = tools_for(demo_snapshot)
    r = t.call("inspect_function", {"name": "require_invoice_owner"})
    assert r.ok and "owner_id" in r.output and "app/auth.py" in r.output
    assert "app/auth.py" in t.call("find_symbol", {"name": "login_required"}).output
    refs = t.call("find_references", {"name": "read_attachment"}).output
    assert "download_attachment" in refs
    imps = t.call("inspect_imports", {"path": "app/routes_files.py"}).output
    assert "app/storage.py" in imps or "app/__init__.py" in imps


def test_tool_output_truncated(demo_snapshot):
    t = tools_for(demo_snapshot, Limits(max_tool_output_chars=50))
    r = t.call("search_code", {"query": "import"})
    assert "[truncated" in r.output


def test_discovery_finds_cross_file_candidates(demo_snapshot):
    cands = discover_candidates(CodeIndex(demo_snapshot))
    keys = {(c.category, c.path, c.function) for c in cands}
    assert (Category.IDOR, "app/routes_invoices.py", "view_invoice") in keys
    assert (Category.PATH_TRAVERSAL, "app/storage.py", "read_attachment") in keys
    pt = [c for c in cands if c.function == "read_attachment"][0]
    assert "app/routes_files.py" in pt.related_files
    assert (Category.INSECURE_RANDOMNESS, "app/tokens.py", "new_password_reset_token") in keys


def test_merge_candidates_dedupes_and_orders():
    from security_agent.discovery import Candidate

    a = Candidate("C-1", Category.PATH_TRAVERSAL, "x.py", 3, 3, "f", "scanner", "scanner", ["F-1"], priority=3)
    b = Candidate("C-2", Category.PATH_TRAVERSAL, "x.py", 4, 4, "f", "heur", "discovery", priority=2)
    c = Candidate("C-3", Category.INSECURE_RANDOMNESS, "y.py", 1, 1, None, "r", "discovery", priority=1)
    out = merge_candidates([a], [b, c])
    assert len(out) == 2 and out[0].origin == "scanner+discovery" and out[0].scanner_finding_ids == ["F-1"]
