"""Replays recorded real-model mode-C investigations (tests/fixtures/recorded_agent) offline.

The fixtures were recorded from a real gpt-4.1-mini run on evaluation/development (prompt 2026-12-13.4).
Replaying them through the real agent loop, tools and evidence validator checks that the loop, the tool
interface and evidence validation still accept what the model actually did. It does not re-measure the model."""

import json
from pathlib import Path

from security_agent.agent import investigate
from security_agent.code_index import CodeIndex
from security_agent.config import Settings
from security_agent.discovery import discover_candidates
from security_agent.evidence import validate_finding
from security_agent.findings import Usage
from security_agent.llm import ChatResponse, MockBackend, ToolCall
from security_agent.snapshot import snapshot_local
from security_agent.tools import InvestigationTools

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "recorded_agent"
DEV = ROOT / "evaluation" / "development" / "cases"


def replay(case: str, store: Path):
    rec = json.loads((FIXTURES / f"{case}.json").read_text())
    snap = snapshot_local(DEV / case, store)
    idx = CodeIndex(snap)
    settings = Settings.from_env(env={})
    tools = InvestigationTools(idx, [], settings.limits)
    cands = discover_candidates(idx)
    outcomes = []
    for inv in rec["investigations"]:
        want = inv["candidate"]
        same = [c for c in cands if c.path == want["path"] and c.category.value == want["category"]]
        assert same, f"discovery no longer nominates {want}"
        cand = min(same, key=lambda c: abs(c.start_line - want["start_line"]))
        script = [ChatResponse(None, [ToolCall(f"r{i}", s["tool"], json.dumps(s["arguments"]))], 0, 0, "recorded")
                  for i, s in enumerate(inv["steps"])]
        script.append(ChatResponse(None, [ToolCall("submit", "submit_conclusion", json.dumps(inv["conclusion"]))],
                                   0, 0, "recorded"))
        out = investigate(cand, idx, tools, MockBackend(script=script), settings, Usage(), {},
                          settings.limits.max_tool_calls_per_candidate)
        finding = validate_finding(snap.path, out.finding, set(snap.files)) if out.finding else None
        outcomes.append((inv, out, finding))
    return outcomes
