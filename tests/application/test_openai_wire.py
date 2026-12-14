"""Exercises OpenAICompatibleBackend against a local stub HTTP server that speaks the Chat
Completions wire format. Verifies request shape, tool-call parsing and usage accounting
without any real model or network access. This does NOT validate model quality."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from security_agent import pipeline
from security_agent.config import Settings
from security_agent.findings import ScannerRun


def completion(message, prompt=11, completion_tokens=7):
    return {"id": "x", "object": "chat.completion", "created": 0, "model": "stub-model",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if message.get("tool_calls") else "stop"}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion_tokens, "total_tokens": prompt + completion_tokens}}


@pytest.fixture
def stub_server():
    requests = []
    replies = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append({"path": self.path, "body": body, "auth": self.headers.get("Authorization")})
            out = json.dumps(replies.pop(0) if replies else completion({"role": "assistant", "content": '{"findings": []}'})).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, requests, replies
    srv.shutdown()


def settings_for(srv):
    return Settings.from_env(env={"LLM_PROVIDER": "openai_compatible", "MODEL_NAME": "stub-model",
                                  "OPENAI_BASE_URL": f"http://127.0.0.1:{srv.server_port}/v1",
                                  "AGENT_MAX_CANDIDATES": "1"})


def test_combined_mode_over_wire(monkeypatch, stub_server, demo_snapshot):
    srv, requests, replies = stub_server
    pipeline.clear_scan_cache()
    monkeypatch.setattr(pipeline, "run_scanners", lambda s, st, r=None: ([ScannerRun(tool="bandit", ok=True)], [], []))
    conclusion = {"status": "dismissed", "category": "missing_object_authorization", "title": "Owner filtered",
                  "path": "app/routes_invoices.py", "start_line": 13, "end_line": 19, "severity": "info",
                  "confidence": "low", "evidence": [], "rationale": "stub"}
    replies.extend([
        completion({"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "inspect_function", "arguments": json.dumps({"name": "view_invoice"})}}]}),
        completion({"role": "assistant", "content": None, "tool_calls": [
            {"id": "c2", "type": "function", "function": {"name": "submit_conclusion", "arguments": json.dumps(conclusion)}}]}),
    ])
    res = pipeline.run_mode(demo_snapshot, "combined", settings_for(srv))
    assert res.illustrative is False and res.model["model"] == "stub-model"
    assert res.usage.llm_calls == 2 and res.usage.total_tokens == 36 and res.usage.cost_kind == "zero_local"
    assert requests[0]["path"].endswith("/chat/completions")
    body = requests[0]["body"]
    assert body["model"] == "stub-model" and any(t["function"]["name"] == "submit_conclusion" for t in body["tools"])
    # second request carries the tool result back with the matching tool_call_id
    tool_msgs = [m for m in requests[1]["body"]["messages"] if m["role"] == "tool"]
    assert tool_msgs[0]["tool_call_id"] == "c1" and "untrusted_tool_output" in tool_msgs[0]["content"]
    assert any(f.status.value == "dismissed" for f in res.findings)


def test_llm_only_mode_over_wire(stub_server, demo_snapshot):
    srv, requests, replies = stub_server
    res = pipeline.run_mode(demo_snapshot, "llm", settings_for(srv))
    assert res.status == "completed" and res.finding_count == 0 and not res.illustrative
    assert requests[0]["body"].get("response_format") == {"type": "json_object"}


def test_forced_tool_choice_wire_shape(stub_server):
    """The final conclusion turn sends a named tool_choice (SEC-009/010)."""
    from security_agent.llm import OpenAICompatibleBackend
    srv, requests, replies = stub_server
    backend = OpenAICompatibleBackend(settings_for(srv))
    spec = [{"type": "function", "function": {"name": "submit_conclusion", "parameters": {"type": "object"}}}]
    backend.chat([{"role": "user", "content": "x"}], tools=spec, force_tool="submit_conclusion")
    backend.chat([{"role": "user", "content": "x"}], tools=spec)
    assert requests[0]["body"]["tool_choice"] == {"type": "function", "function": {"name": "submit_conclusion"}}
    assert requests[1]["body"]["tool_choice"] == "auto"
