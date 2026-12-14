import json

from security_agent.agent import investigate, run_llm_only
from security_agent.code_index import CodeIndex
from security_agent.config import Limits, Settings
from security_agent.discovery import discover_candidates
from security_agent.evidence import validate_finding
from security_agent.findings import FindingSource, InvestigationStatus, Usage
from security_agent.llm import ChatResponse, LLMError, MockBackend, ToolCall
from security_agent.tools import InvestigationTools


def setup(snap, limits=None):
    idx = CodeIndex(snap)
    tools = InvestigationTools(idx, [], limits or Limits())
    cand = [c for c in discover_candidates(idx) if c.function == "read_attachment"][0]
    return idx, tools, cand


def tc(name, args, i=1):
    return ChatResponse(None, [ToolCall(f"t{i}", name, json.dumps(args))], 10, 5, "scripted")


CONFIRM = {
    "status": "confirmed", "category": "path_traversal", "title": "Attachment path escapes directory",
    "path": "app/storage.py", "start_line": 10, "end_line": 13, "severity": "high", "confidence": "medium",
    "evidence": [{"path": "app/storage.py", "start_line": 11, "end_line": 11,
                  "quote": "path = os.path.normpath(os.path.join(ATTACHMENT_DIR, filename))"},
                 {"path": "app/routes_files.py", "start_line": 11, "end_line": 12,
                  "quote": 'filename = request.args.get("name", "")'}],
    "related_files": ["app/routes_files.py"], "impact": "read arbitrary files",
    "rationale": "normpath does not confine; no containment check.", "recommendation": "resolve + is_relative_to",
}


def test_agent_confirms_with_trace_and_valid_evidence(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    backend = MockBackend(script=[
        tc("find_references", {"name": "read_attachment"}, 1),
        tc("inspect_function", {"name": "download_attachment", "path": "app/routes_files.py"}, 2),
        tc("submit_conclusion", CONFIRM, 3),
    ])
    usage = Usage()
    out = investigate(cand, idx, tools, backend, Settings.from_env(env={}), usage, {}, tool_budget=8)
    assert out.stop_reason == "concluded"
    f = validate_finding(demo_snapshot.path, out.finding, set(demo_snapshot.files))
    assert f.status == InvestigationStatus.CONFIRMED and f.source == FindingSource.AGENT_DISCOVERY
    assert [t.tool for t in f.trace] == ["find_references", "inspect_function", "submit_conclusion"]
    assert usage.llm_calls == 3 and usage.total_tokens == 45 and usage.tool_calls == 3


def test_agent_tool_budget_exhausted(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    backend = MockBackend(script=[tc("list_files", {}, i) for i in range(10)])
    out = investigate(cand, idx, tools, backend, Settings.from_env(env={}), Usage(), {}, tool_budget=3)
    assert out.finding is None and out.stop_reason == "tool_budget_exhausted" and len(out.trace) == 3


def test_agent_repeated_tool_failure_stops(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    backend = MockBackend(script=[tc("read_file_range", {"path": f"../x{i}", "start_line": 1, "end_line": 2}, i)
                                  for i in range(5)])
    out = investigate(cand, idx, tools, backend, Settings.from_env(env={}), Usage(), {}, tool_budget=8)
    assert out.stop_reason == "repeated_tool_failure"


def test_agent_llm_error_is_recorded(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)

    class Broken:
        illustrative = False

        def chat(self, *a, **k):
            raise LLMError("connection refused")

        def info(self):
            return {}

    out = investigate(cand, idx, tools, Broken(), Settings.from_env(env={}), Usage(), {}, tool_budget=8)
    assert out.finding is None and out.stop_reason.startswith("llm_error")


def test_malformed_conclusion_rejected(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    bad = dict(CONFIRM, path="../../etc/passwd")
    out = investigate(cand, idx, tools, MockBackend(script=[tc("submit_conclusion", bad)]),
                      Settings.from_env(env={}), Usage(), {}, tool_budget=8)
    assert out.finding is None and out.stop_reason == "invalid_conclusion" and out.rejected


def test_repository_text_is_wrapped_as_untrusted(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    seen = []

    class Spy(MockBackend):
        def chat(self, messages, tools=None, json_mode=False):
            seen.append(json.loads(json.dumps(messages)))
            return super().chat(messages, tools, json_mode)

    investigate(cand, idx, tools, Spy(), Settings.from_env(env={}), Usage(), {}, tool_budget=8)
    first_user = seen[0][1]["content"]
    assert "<untrusted_source>" in first_user and "UNTRUSTED DATA" in seen[0][0]["content"]
    tool_msgs = [m for m in seen[-1] if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[0]["content"].startswith("<untrusted_tool_output")


def test_llm_only_parses_and_rejects(demo_snapshot):
    idx = CodeIndex(demo_snapshot)
    good = {"status": "confirmed", "category": "idor", "title": "Missing owner check", "path": "app/routes_invoices.py",
            "start_line": 15, "end_line": 19, "severity": "high", "confidence": "medium",
            "evidence": [{"path": "app/routes_invoices.py", "start_line": 16, "end_line": 16,
                          "quote": "invoice = db.get_invoice_by_id(invoice_id)"}], "rationale": "r"}
    bad = {"status": "maybe", "path": "x.py"}
    backend = MockBackend(script=[ChatResponse("```json\n" + json.dumps({"findings": [good, bad]}) + "\n```", [], 100, 20)])
    out = run_llm_only(idx, backend, Settings.from_env(env={}), Usage())
    assert len(out.findings) == 1 and out.findings[0].category.value == "missing_object_authorization"
    assert len(out.rejected) == 1 and not out.truncated
    assert set(out.context_files) == set(demo_snapshot.python_files)


def test_llm_only_context_truncation_is_reported(demo_snapshot):
    idx = CodeIndex(demo_snapshot)
    settings = Settings.from_env(env={})
    settings = Settings(**{**settings.__dict__, "limits": Limits(max_llm_context_chars=1500)})
    out = run_llm_only(idx, MockBackend(), settings, Usage())
    assert out.truncated and len(out.context_files) < len(demo_snapshot.python_files)


def test_agent_final_forced_conclusion_at_budget(demo_snapshot):
    """After the investigation budget, one forced submit_conclusion turn is allowed (SEC-009/010 fix)."""
    idx, tools, cand = setup(demo_snapshot)
    backend = MockBackend(script=[tc("list_files", {}, 1), tc("list_files", {}, 2), tc("submit_conclusion", CONFIRM, 3)])
    out = investigate(cand, idx, tools, backend, Settings.from_env(env={}), Usage(), {}, tool_budget=2)
    assert out.stop_reason == "concluded_at_budget"
    assert backend.last_force_tool == "submit_conclusion"
    assert out.finding is not None and out.finding.status == InvestigationStatus.CONFIRMED
    assert [t.tool for t in out.trace] == ["list_files", "list_files", "submit_conclusion"]


def test_agent_budget_note_in_tool_results(demo_snapshot):
    idx, tools, cand = setup(demo_snapshot)
    seen = []

    class Recorder(MockBackend):
        def chat(self, messages, tools=None, json_mode=False, force_tool=None):
            seen.append([m["content"] for m in messages if m.get("role") == "tool"])
            return super().chat(messages, tools, json_mode, force_tool)

    backend = Recorder(script=[tc("list_files", {}, 1), tc("submit_conclusion", CONFIRM, 2)])
    out = investigate(cand, idx, tools, backend, Settings.from_env(env={}), Usage(), {}, tool_budget=3)
    assert out.stop_reason == "concluded"
    assert seen[1] and seen[1][-1].endswith("[budget] 2 investigation tool call(s) remain.")
