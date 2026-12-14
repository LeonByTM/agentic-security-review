"""Mode B (standalone LLM review) and mode C (bounded agentic investigation loop)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from pydantic import ValidationError

from .code_index import CodeIndex
from .config import Settings
from .discovery import Candidate
from .findings import (
    Category, Confidence, Evidence, Finding, FindingSource, InvestigationStatus, Severity, ToolCallRecord, Usage,
)
from .llm import ChatResponse, LLMBackend, LLMError, parse_json_object
from .prompts import (
    AGENT_SYSTEM, FINAL_CONCLUSION_REQUEST, LLM_ONLY_SYSTEM, budget_note, candidate_message, wrap_tool_output,
)
from .safety import redact
from .tools import InvestigationTools, openai_tool_specs

CATEGORY_ALIASES = {
    "idor": Category.IDOR, "missing_authorization": Category.IDOR, "broken_access_control": Category.IDOR,
    "missing_access_control": Category.IDOR, "path-traversal": Category.PATH_TRAVERSAL,
    "directory_traversal": Category.PATH_TRAVERSAL, "random": Category.INSECURE_RANDOMNESS,
    "weak_randomness": Category.INSECURE_RANDOMNESS, "sqli": Category.SQL_INJECTION,
}


def coerce_category(value: str | None) -> Category:
    v = (value or "other").strip().lower().replace(" ", "_")
    try:
        return Category(v)
    except ValueError:
        return CATEGORY_ALIASES.get(v, Category.OTHER)


def finding_from_payload(payload: dict, source: FindingSource, default_status: str = "uncertain",
                         **extra) -> Finding:
    """Build a Finding from model JSON. Raises ValidationError/ValueError on malformed data."""
    if not isinstance(payload, dict):
        raise ValueError("conclusion is not an object")
    status = str(payload.get("status", default_status)).lower()
    if status not in ("confirmed", "dismissed", "uncertain"):
        raise ValueError(f"invalid status {status!r}")
    evidence = []
    for e in payload.get("evidence") or []:
        if isinstance(e, dict):
            evidence.append(Evidence(path=e.get("path", ""), start_line=int(e.get("start_line", 0)),
                                     end_line=int(e.get("end_line", e.get("start_line", 0))),
                                     quote=str(e.get("quote", ""))[:4000], note=str(e.get("note", ""))[:500]))
    sev = str(payload.get("severity", "medium")).lower()
    conf = str(payload.get("confidence", "low")).lower()
    return Finding(
        category=coerce_category(payload.get("category")),
        title=str(payload.get("title") or "Untitled finding")[:200],
        description=str(payload.get("description", ""))[:4000],
        path=str(payload.get("path", "")),
        start_line=int(payload.get("start_line", 0)),
        end_line=int(payload.get("end_line", payload.get("start_line", 0))),
        evidence=evidence,
        related_files=[str(p) for p in (payload.get("related_files") or []) if isinstance(p, str)][:20],
        source=source,
        severity=Severity(sev) if sev in Severity._value2member_map_ else Severity.MEDIUM,
        confidence=Confidence(conf) if conf in Confidence._value2member_map_ else Confidence.LOW,
        status=InvestigationStatus(status),
        impact=str(payload.get("impact", ""))[:1500],
        rationale=str(payload.get("rationale", ""))[:3000],
        recommendation=str(payload.get("recommendation", ""))[:2000],
        limitations=str(payload.get("limitations", ""))[:1500],
        **extra,
    )


# --------------------------------------------------------------------------- mode B
@dataclass
class LLMOnlyOutcome:
    findings: list[Finding]
    rejected: list[dict]
    context_files: list[str]
    truncated: bool
    error: str | None = None


def build_fixed_context(index: CodeIndex, max_chars: int) -> tuple[str, list[str], bool]:
    """Documented source-selection strategy for mode B: all Python files in lexicographic path order,
    each with line numbers, until the character budget is reached. Files that do not fit are omitted
    entirely (never cut mid-file) and listed as omitted."""
    parts, used, included, truncated = [], 0, [], False
    for rel in sorted(index.files):
        fi = index.files[rel]
        body = "\n".join(f"{i}: {line}" for i, line in enumerate(fi.lines, 1))
        block = f"=== FILE: {rel} ===\n{redact(body)}\n"
        if used + len(block) > max_chars:
            truncated = True
            continue
        parts.append(block)
        used += len(block)
        included.append(rel)
    omitted = sorted(set(index.files) - set(included))
    if omitted:
        parts.append("=== OMITTED (context budget): " + ", ".join(omitted[:200]) + " ===")
    return "\n".join(parts), included, truncated


def run_llm_only(index: CodeIndex, backend: LLMBackend, settings: Settings, usage: Usage) -> LLMOnlyOutcome:
    context, included, truncated = build_fixed_context(index, settings.limits.max_llm_context_chars)
    messages = [
        {"role": "system", "content": LLM_ONLY_SYSTEM},
        {"role": "user", "content": f"<untrusted_source>\n{context}\n</untrusted_source>"},
    ]
    try:
        resp = backend.chat(messages, tools=None, json_mode=True)
    except LLMError as exc:
        return LLMOnlyOutcome([], [], included, truncated, error=str(exc))
    usage.add(resp.prompt_tokens, resp.completion_tokens)
    data = parse_json_object(resp.content)
    if data is None or not isinstance(data.get("findings"), list):
        return LLMOnlyOutcome([], [{"error": "model output was not the required JSON object",
                                    "raw": (resp.content or "")[:2000]}], included, truncated,
                              error="unparseable model output")
    findings, rejected = [], []
    for item in data["findings"]:
        try:
            findings.append(finding_from_payload(item, FindingSource.LLM_REVIEW))
        except (ValidationError, ValueError, TypeError) as exc:
            rejected.append({"error": str(exc)[:500], "raw": item if isinstance(item, dict) else str(item)[:500]})
    return LLMOnlyOutcome(findings, rejected, included, truncated)


# --------------------------------------------------------------------------- mode C
@dataclass
class InvestigationOutcome:
    candidate: Candidate
    finding: Finding | None
    stop_reason: str
    trace: list[ToolCallRecord] = field(default_factory=list)
    rejected: dict | None = None


def _initial_context(index: CodeIndex, c: Candidate) -> str:
    fn = index.function_at(c.path, c.start_line)
    if fn:
        start, end = fn.start_line, min(fn.end_line, fn.start_line + 80)
    else:
        start, end = max(1, c.start_line - 10), c.end_line + 10
    return redact(f"{c.path} lines {start}-{end}:\n" + index.numbered(c.path, start, end))


def investigate(candidate: Candidate, index: CodeIndex, tools: InvestigationTools, backend: LLMBackend,
                settings: Settings, usage: Usage, scanner_by_id: dict[str, Finding],
                tool_budget: int) -> InvestigationOutcome:
    cand_json = json.dumps(candidate.to_prompt_dict(), indent=1)
    messages: list[dict] = [
        {"role": "system", "content": AGENT_SYSTEM},
        {"role": "user", "content": candidate_message(cand_json, _initial_context(index, candidate))},
    ]
    specs = openai_tool_specs()
    trace: list[ToolCallRecord] = []
    consecutive_failures = 0
    last_signature = None
    steps = 0
    nudged = False
    while True:
        if usage.total_tokens is not None and usage.total_tokens >= settings.limits.max_total_tokens:
            return InvestigationOutcome(candidate, None, "token_budget_exhausted", trace)
        if steps >= tool_budget:
            # The budget limits investigation tools; one final turn may only submit the conclusion.
            return _final_conclusion(candidate, messages, backend, usage, trace, scanner_by_id, steps)
        try:
            resp: ChatResponse = backend.chat(messages, tools=specs)
        except LLMError as exc:
            return InvestigationOutcome(candidate, None, f"llm_error: {str(exc)[:200]}", trace)
        usage.add(resp.prompt_tokens, resp.completion_tokens)
        if not resp.tool_calls:
            payload = parse_json_object(resp.content)
            if payload and "status" in payload:
                return _conclude(candidate, payload, trace, scanner_by_id, "concluded")
            if nudged:
                return InvestigationOutcome(candidate, None, "no_structured_conclusion", trace)
            nudged = True
            messages.append({"role": "assistant", "content": resp.content or ""})
            messages.append({"role": "user", "content": "Call submit_conclusion now with your structured conclusion."})
            continue
        messages.append({
            "role": "assistant", "content": resp.content or None,
            "tool_calls": [{"id": tc.id, "type": "function",
                            "function": {"name": tc.name, "arguments": tc.arguments}} for tc in resp.tool_calls],
        })
        for tc in resp.tool_calls:
            steps += 1
            usage.tool_calls += 1
            try:
                args = json.loads(tc.arguments or "{}")
            except json.JSONDecodeError:
                args = None
            if tc.name == "submit_conclusion":
                trace.append(ToolCallRecord(step=steps, tool=tc.name, arguments={"status": (args or {}).get("status")},
                                            ok=isinstance(args, dict), summary="conclusion submitted"))
                if not isinstance(args, dict):
                    return InvestigationOutcome(candidate, None, "invalid_conclusion", trace,
                                                rejected={"error": "unparseable conclusion arguments",
                                                          "raw": (tc.arguments or "")[:2000]})
                return _conclude(candidate, args, trace, scanner_by_id, "concluded")
            result = tools.call(tc.name, args if isinstance(args, dict) else None)
            safe_args = {k: v for k, v in (args or {}).items() if isinstance(v, (str, int, bool))} if isinstance(args, dict) else {}
            trace.append(ToolCallRecord(step=steps, tool=tc.name, arguments=safe_args, ok=result.ok,
                                        summary=result.output.splitlines()[0][:200] if result.output else "",
                                        evidence_refs=result.evidence_refs))
            messages.append({"role": "tool", "tool_call_id": tc.id,
                             "content": wrap_tool_output(tc.name, result.output) + budget_note(tool_budget - steps)})
            signature = (tc.name, json.dumps(args, sort_keys=True) if isinstance(args, dict) else tc.arguments)
            consecutive_failures = 0 if result.ok else consecutive_failures + 1
            if consecutive_failures >= 3:
                return InvestigationOutcome(candidate, None, "repeated_tool_failure", trace)
            if signature == last_signature and not result.ok:
                return InvestigationOutcome(candidate, None, "repeated_identical_failure", trace)
            last_signature = signature


def _final_conclusion(candidate: Candidate, messages: list[dict], backend: LLMBackend, usage: Usage,
                      trace: list[ToolCallRecord], scanner_by_id: dict[str, Finding], steps: int) -> InvestigationOutcome:
    """After the investigation-tool budget is used up, ask once for a conclusion with only
    submit_conclusion available (forced). Anything else ends as tool_budget_exhausted."""
    submit_spec = [s for s in openai_tool_specs() if s["function"]["name"] == "submit_conclusion"]
    messages.append({"role": "user", "content": FINAL_CONCLUSION_REQUEST})
    try:
        resp = backend.chat(messages, tools=submit_spec, force_tool="submit_conclusion")
    except LLMError as exc:
        # Some OpenAI-compatible servers reject a named tool_choice: retry once with only the submit tool offered.
        try:
            resp = backend.chat(messages, tools=submit_spec)
        except LLMError as exc2:
            return InvestigationOutcome(candidate, None, f"llm_error: final conclusion turn: {str(exc2)[:150]}", trace,
                                        rejected={"error": f"forced conclusion failed: {str(exc)[:300]}"})
    usage.add(resp.prompt_tokens, resp.completion_tokens)
    for tc in resp.tool_calls:
        if tc.name != "submit_conclusion":
            continue
        usage.tool_calls += 1
        try:
            args = json.loads(tc.arguments or "{}")
        except json.JSONDecodeError:
            args = None
        trace.append(ToolCallRecord(step=steps + 1, tool=tc.name, arguments={"status": (args or {}).get("status")},
                                    ok=isinstance(args, dict), summary="conclusion submitted at tool budget"))
        if not isinstance(args, dict):
            return InvestigationOutcome(candidate, None, "invalid_conclusion", trace,
                                        rejected={"error": "unparseable conclusion arguments",
                                                  "raw": (tc.arguments or "")[:2000]})
        return _conclude(candidate, args, trace, scanner_by_id, "concluded_at_budget")
    payload = parse_json_object(resp.content) if not resp.tool_calls else None
    if payload and "status" in payload:
        return _conclude(candidate, payload, trace, scanner_by_id, "concluded_at_budget")
    return InvestigationOutcome(candidate, None, "tool_budget_exhausted", trace)


def _conclude(candidate: Candidate, payload: dict, trace: list[ToolCallRecord], scanner_by_id: dict[str, Finding],
              stop: str) -> InvestigationOutcome:
    scanner = [scanner_by_id[i] for i in candidate.scanner_finding_ids if i in scanner_by_id]
    if scanner:
        primary = scanner[0]
        source, rule_id, scanner_sev = primary.source, primary.rule_id, primary.scanner_severity
        also = [f"{s.source.value}:{s.rule_id}" for s in scanner[1:]] + primary.also_reported_by
    else:
        source, rule_id, scanner_sev, also = FindingSource.AGENT_DISCOVERY, None, None, []
    try:
        finding = finding_from_payload(payload, source, rule_id=rule_id, scanner_severity=scanner_sev,
                                       also_reported_by=also, trace=trace, candidate_id=candidate.id)
    except (ValidationError, ValueError, TypeError) as exc:
        return InvestigationOutcome(candidate, None, "invalid_conclusion", trace,
                                    rejected={"error": str(exc)[:500], "raw": payload})
    return InvestigationOutcome(candidate, finding, stop, trace)


def unresolved_finding(outcome: InvestigationOutcome, scanner_by_id: dict[str, Finding]) -> Finding:
    """Represent a candidate whose investigation stopped without a conclusion, as `uncertain`."""
    c = outcome.candidate
    scanner = [scanner_by_id[i] for i in c.scanner_finding_ids if i in scanner_by_id]
    src = scanner[0].source if scanner else FindingSource.AGENT_DISCOVERY
    return Finding(
        category=c.category, title=f"Unresolved candidate: {c.category.value}", description=c.reason[:4000],
        path=c.path, start_line=c.start_line, end_line=max(c.start_line, c.end_line), source=src,
        rule_id=scanner[0].rule_id if scanner else None,
        scanner_severity=scanner[0].scanner_severity if scanner else None,
        severity=Severity.INFO, confidence=Confidence.LOW, status=InvestigationStatus.UNCERTAIN,
        rationale=f"Investigation stopped without a valid conclusion ({outcome.stop_reason}).",
        limitations="No conclusion; treat as not assessed.", trace=outcome.trace, candidate_id=c.id,
        related_files=c.related_files,
    )
