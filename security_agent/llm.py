"""Model backends: OpenAI-compatible Chat Completions and a deterministic mock.

The backend is chosen by LLM_PROVIDER and never switched silently. A refused
model gate produces a *blocked* run, never a fallback to another model.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .config import Settings


class LLMError(RuntimeError):
    pass


class ModelBlocked(LLMError):
    """Model use is not permitted by configuration (e.g. paid endpoint without approval)."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str  # raw JSON string as returned by the model


@dataclass
class ChatResponse:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    model: str | None = None
    finish_reason: str | None = None


class LLMBackend(Protocol):
    illustrative: bool

    def chat(self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False,
             force_tool: str | None = None) -> ChatResponse: ...

    def info(self) -> dict: ...


class OpenAICompatibleBackend:
    """Chat Completions client for OpenAI or any OpenAI-compatible server (e.g. Ollama, vLLM, LM Studio)."""

    illustrative = False

    def __init__(self, settings: Settings):
        allowed, reason = settings.model_gate()
        if not allowed:
            raise ModelBlocked(reason)
        try:
            from openai import OpenAI
        except ImportError as exc:  # pragma: no cover
            raise LLMError("openai package is not installed") from exc
        self.settings = settings
        self.client = OpenAI(
            base_url=settings.base_url,
            api_key=settings.api_key or "not-needed-for-local-endpoint",
            timeout=settings.limits.llm_timeout_s,
            max_retries=2,  # SDK retries 429/5xx with backoff
        )
        self.gate_reason = reason

    def chat(self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False,
             force_tool: str | None = None) -> ChatResponse:
        kwargs: dict[str, Any] = {"model": self.settings.model_name, "messages": messages,
                                  "temperature": self.settings.temperature}
        if tools:
            kwargs["tools"] = tools
            # force_tool: the model must call exactly this tool (used for the final conclusion turn)
            kwargs["tool_choice"] = ({"type": "function", "function": {"name": force_tool}} if force_tool else "auto")
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            resp = self.client.chat.completions.create(**kwargs)
        except Exception as exc:
            # Some local servers reject response_format; retry once without it (same model, same endpoint).
            if json_mode and "response_format" in str(exc):
                kwargs.pop("response_format", None)
                try:
                    resp = self.client.chat.completions.create(**kwargs)
                except Exception as exc2:
                    raise LLMError(f"{exc2.__class__.__name__}: {str(exc2)[:300]}") from exc2
            else:
                raise LLMError(f"{exc.__class__.__name__}: {str(exc)[:300]}") from exc
        choice = resp.choices[0]
        msg = choice.message
        calls = [ToolCall(tc.id, tc.function.name, tc.function.arguments or "{}") for tc in (msg.tool_calls or [])]
        usage = getattr(resp, "usage", None)
        return ChatResponse(
            content=msg.content, tool_calls=calls,
            prompt_tokens=getattr(usage, "prompt_tokens", None), completion_tokens=getattr(usage, "completion_tokens", None),
            model=getattr(resp, "model", None), finish_reason=choice.finish_reason,
        )

    def info(self) -> dict:
        return {"provider": "openai_compatible", "model": self.settings.model_name,
                "endpoint_host": self.settings.endpoint_host, "endpoint_is_free": self.settings.endpoint_is_free,
                "gate": self.gate_reason, "illustrative": False}


class MockBackend:
    """Deterministic offline backend for tests and UI development.

    Output is ILLUSTRATIVE ONLY: it performs no reasoning. In tool mode it reads the
    candidate's source line and concludes `uncertain`; in JSON mode it returns no findings.
    A `script` of ChatResponse objects can be supplied to drive tests precisely.
    """

    illustrative = True

    def __init__(self, script: list[ChatResponse] | None = None):
        self.script = list(script) if script else None
        self.calls = 0
        self.last_force_tool: str | None = None

    def chat(self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False,
             force_tool: str | None = None) -> ChatResponse:
        self.calls += 1
        self.last_force_tool = force_tool
        if self.script is not None:
            if not self.script:
                raise LLMError("mock script exhausted")
            return self.script.pop(0)
        if json_mode or not tools:
            return ChatResponse(content=json.dumps({"findings": []}), prompt_tokens=0, completion_tokens=0, model="mock")
        cand = _extract_candidate(messages)
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if cand and not tool_msgs and force_tool != "submit_conclusion":
            args = {"path": cand["path"], "start_line": cand["start_line"], "end_line": cand["end_line"]}
            return ChatResponse(None, [ToolCall(f"mock-{self.calls}", "read_file_range", json.dumps(args))], 0, 0, "mock")
        quote = ""
        if tool_msgs:
            m = re.search(r"^\s*(\d+): (.*)$", str(tool_msgs[-1].get("content", "")), re.MULTILINE)
            if m:
                quote = m.group(2)
        cand = cand or {"path": "unknown.py", "start_line": 1, "end_line": 1, "category": "other"}
        conclusion = {
            "status": "uncertain", "category": cand.get("category", "other"),
            "title": "Mock investigation (no model reasoning)",
            "path": cand["path"], "start_line": cand["start_line"], "end_line": cand["start_line"],
            "severity": "info", "confidence": "low",
            "evidence": [{"path": cand["path"], "start_line": cand["start_line"], "end_line": cand["start_line"],
                          "quote": quote}] if quote.strip() else [],
            "rationale": "Mock provider: deterministic placeholder. No vulnerability assessment was performed.",
            "recommendation": "Run with a permitted model backend to obtain a real assessment.",
            "limitations": "Illustrative mock output; not a model result.",
        }
        return ChatResponse(None, [ToolCall(f"mock-{self.calls}", "submit_conclusion", json.dumps(conclusion))], 0, 0, "mock")

    def info(self) -> dict:
        return {"provider": "mock", "model": "mock", "illustrative": True,
                "note": "deterministic placeholder; no model reasoning"}


def _extract_candidate(messages: list[dict]) -> dict | None:
    for m in messages:
        if m.get("role") == "user":
            mt = re.search(r"<candidate>\s*(\{.*?\})\s*</candidate>", str(m.get("content", "")), re.DOTALL)
            if mt:
                try:
                    return json.loads(mt.group(1))
                except json.JSONDecodeError:
                    return None
    return None


def make_backend(settings: Settings) -> LLMBackend:
    if settings.provider == "mock":
        return MockBackend()
    if settings.provider == "openai_compatible":
        return OpenAICompatibleBackend(settings)
    raise ModelBlocked(f"unknown LLM_PROVIDER '{settings.provider}'")


def parse_json_object(text: str | None) -> dict | None:
    """Extract the first JSON object from model text (handles ```json fences)."""
    if not text:
        return None
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else None
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                val = json.loads(text[start:end + 1])
                return val if isinstance(val, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def now_monotonic() -> float:
    return time.monotonic()
