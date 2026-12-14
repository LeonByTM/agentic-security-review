"""Bounded, read-only investigation tools exposed to the model (SEC-005, SEC-006).

The model chooses which tool to call next; it never gets a shell or unrestricted
filesystem access. Every tool:
  * validates typed arguments,
  * resolves paths inside the snapshot (no traversal, no symlinks),
  * returns bounded, line-numbered, secret-redacted text.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Callable

from .code_index import CodeIndex
from .config import Limits
from .findings import Finding
from .safety import PathViolation, redact, resolve_under, truncate


class ToolError(Exception):
    pass


@dataclass
class ToolResult:
    ok: bool
    output: str
    evidence_refs: list[str] = field(default_factory=list)


def _str(args: dict, key: str, required: bool = True, max_len: int = 300) -> str | None:
    v = args.get(key)
    if v is None:
        if required:
            raise ToolError(f"missing argument '{key}'")
        return None
    if not isinstance(v, str) or len(v) > max_len:
        raise ToolError(f"argument '{key}' must be a string of at most {max_len} chars")
    return v


def _int(args: dict, key: str, default: int | None = None, lo: int = 1, hi: int = 10**7) -> int:
    v = args.get(key, default)
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or not (lo <= v <= hi):
        raise ToolError(f"argument '{key}' must be an integer in [{lo}, {hi}]")
    return v


class InvestigationTools:
    def __init__(self, index: CodeIndex, scanner_findings: list[Finding], limits: Limits):
        self.index = index
        self.root = index.root
        self.files = list(index.snapshot.files)
        self.scanner_findings = scanner_findings
        self.limits = limits
        self._tools: dict[str, Callable[[dict], ToolResult]] = {
            "list_files": self.list_files,
            "read_file_range": self.read_file_range,
            "search_code": self.search_code,
            "find_symbol": self.find_symbol,
            "find_references": self.find_references,
            "inspect_function": self.inspect_function,
            "inspect_imports": self.inspect_imports,
            "get_scanner_findings": self.get_scanner_findings,
        }

    # -------------------------------------------------------------- dispatch
    def call(self, name: str, args: Any) -> ToolResult:
        if name not in self._tools:
            return ToolResult(False, f"error: unknown tool '{name}'")
        if not isinstance(args, dict):
            return ToolResult(False, "error: arguments must be a JSON object")
        try:
            res = self._tools[name](args)
        except (ToolError, PathViolation) as exc:
            return ToolResult(False, f"error: {exc}")
        except Exception as exc:  # defensive: tools must not crash the run
            return ToolResult(False, f"error: {exc.__class__.__name__}")
        res.output = truncate(redact(res.output), self.limits.max_tool_output_chars)
        return res

    def _check_path(self, path: str) -> str:
        resolve_under(self.root, path)  # raises PathViolation
        norm = PurePosixPath(path.replace("\\", "/")).as_posix()
        if norm not in self.files:
            raise ToolError(f"file not in snapshot scope: {path}")
        return norm

    # -------------------------------------------------------------- tools
    def list_files(self, args: dict) -> ToolResult:
        pattern = _str(args, "glob", required=False) or "*"
        matched = [f for f in self.files if fnmatch.fnmatch(f, pattern)]
        out = matched[: self.limits.max_search_results * 3]
        more = len(matched) - len(out)
        return ToolResult(True, "\n".join(out) + (f"\n... {more} more" if more > 0 else ""))

    def read_file_range(self, args: dict) -> ToolResult:
        path = self._check_path(_str(args, "path"))
        start = _int(args, "start_line", 1)
        end = _int(args, "end_line", start + 60)
        if end < start:
            raise ToolError("end_line must be >= start_line")
        end = min(end, start + self.limits.max_read_lines - 1)
        text = self.index.numbered(path, start, end)
        return ToolResult(True, f"{path} lines {start}-{end}:\n{text}", [f"{path}:{start}-{end}"])

    def search_code(self, args: dict) -> ToolResult:
        query = _str(args, "query", max_len=200)
        is_regex = bool(args.get("regex", False))
        glob = _str(args, "glob", required=False) or "*.py"
        try:
            rx = re.compile(query if is_regex else re.escape(query))
        except re.error as exc:
            raise ToolError(f"invalid regex: {exc}")
        hits = []
        for f in self.files:
            if not fnmatch.fnmatch(f, glob):
                continue
            fi = self.index.files.get(f)
            lines = fi.lines if fi else (self.root / f).read_text(errors="replace").splitlines()
            for i, line in enumerate(lines, 1):
                if rx.search(line[:2000]):
                    hits.append(f"{f}:{i}: {line.strip()[:200]}")
                    if len(hits) >= self.limits.max_search_results:
                        return ToolResult(True, "\n".join(hits) + "\n... result limit reached")
        return ToolResult(True, "\n".join(hits) or "no matches")

    def find_symbol(self, args: dict) -> ToolResult:
        name = _str(args, "name", max_len=120)
        res = self.index.find_symbol(name)
        return ToolResult(True, json.dumps(res[: self.limits.max_search_results]) if res else "not found")

    def find_references(self, args: dict) -> ToolResult:
        name = _str(args, "name", max_len=120)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", name):
            raise ToolError("name must be an identifier")
        callers = self.index.callers_of(name.split(".")[-1])
        lines = [f"called by {c.qualname} ({c.path}:{c.start_line}-{c.end_line})" for c in callers]
        text = self.search_code({"query": rf"\b{re.escape(name.split('.')[-1])}\b", "regex": True}).output
        return ToolResult(True, "\n".join(lines[:20]) + ("\n" if lines else "") + "occurrences:\n" + text)

    def inspect_function(self, args: dict) -> ToolResult:
        name = _str(args, "name", max_len=200)
        path = _str(args, "path", required=False)
        if path:
            path = self._check_path(path)
        matches = self.index.find_function(path, name)
        if not matches:
            return ToolResult(False, f"function '{name}' not found" + (f" in {path}" if path else ""))
        parts, refs = [], []
        for f in matches[:3]:
            end = min(f.end_line, f.start_line + self.limits.max_read_lines - 1)
            meta = f.summary()
            meta["calls"] = f.calls[:40]
            parts.append(json.dumps(meta) + "\n" + self.index.numbered(f.path, f.start_line, end))
            refs.append(f"{f.path}:{f.start_line}-{end}")
        return ToolResult(True, "\n\n".join(parts), refs)

    def inspect_imports(self, args: dict) -> ToolResult:
        path = self._check_path(_str(args, "path"))
        fi = self.index.files.get(path)
        if not fi:
            raise ToolError("not a Python file")
        rows = [{"line": i.line, "module": ("." * i.level) + i.module, "names": i.names,
                 "resolved_local_file": i.resolved_path} for i in fi.imports]
        return ToolResult(True, json.dumps(rows))

    def get_scanner_findings(self, args: dict) -> ToolResult:
        path = _str(args, "path", required=False)
        rows = []
        for f in self.scanner_findings:
            if path and f.path != path:
                continue
            rows.append({"id": f.id, "tool": f.source.value, "rule": f.rule_id, "category": f.category.value,
                         "path": f.path, "lines": [f.start_line, f.end_line],
                         "scanner_severity": f.scanner_severity.value if f.scanner_severity else None,
                         "message": f.description[:200]})
        return ToolResult(True, json.dumps(rows[: self.limits.max_search_results]) if rows else "no scanner findings")


CONCLUSION_PROPERTIES = {
    "status": {"type": "string", "enum": ["confirmed", "dismissed", "uncertain"]},
    "category": {"type": "string", "description": "e.g. missing_object_authorization, path_traversal, insecure_randomness, sql_injection, other"},
    "title": {"type": "string"},
    "path": {"type": "string", "description": "relative path of the primary location"},
    "start_line": {"type": "integer"},
    "end_line": {"type": "integer"},
    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
    "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    "evidence": {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "quote": {"type": "string", "description": "exact source text copied from tool output, without line-number prefixes"},
                "note": {"type": "string"},
            },
            "required": ["path", "start_line", "end_line", "quote"],
        },
    },
    "related_files": {"type": "array", "items": {"type": "string"}},
    "impact": {"type": "string"},
    "rationale": {"type": "string", "description": "concise evidence-based rationale"},
    "recommendation": {"type": "string"},
    "limitations": {"type": "string"},
}

TOOL_SCHEMAS: list[dict] = [
    {"name": "list_files", "description": "List files in the snapshot matching a glob.",
     "parameters": {"type": "object", "properties": {"glob": {"type": "string"}}}},
    {"name": "read_file_range", "description": "Read numbered source lines from a file (bounded).",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "start_line": {"type": "integer"},
                                                       "end_line": {"type": "integer"}},
                    "required": ["path", "start_line", "end_line"]}},
    {"name": "search_code", "description": "Search source lines for a literal string (or regex if regex=true).",
     "parameters": {"type": "object", "properties": {"query": {"type": "string"}, "regex": {"type": "boolean"},
                                                       "glob": {"type": "string"}}, "required": ["query"]}},
    {"name": "find_symbol", "description": "Find where a function, class or module-level name is defined.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "find_references", "description": "Find callers and textual references of a name.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "inspect_function", "description": "Show a function's decorators, parameters, calls and numbered source.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}, "path": {"type": "string"}},
                    "required": ["name"]}},
    {"name": "inspect_imports", "description": "List a file's imports and which local files they resolve to.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "get_scanner_findings", "description": "List normalized Bandit/Semgrep findings, optionally for one file.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "submit_conclusion",
     "description": "Finish the investigation of this candidate with a structured, evidence-backed conclusion.",
     "parameters": {"type": "object", "properties": CONCLUSION_PROPERTIES,
                    "required": ["status", "category", "title", "path", "start_line", "end_line",
                                 "severity", "confidence", "evidence", "rationale"]}},
]


def openai_tool_specs() -> list[dict]:
    return [{"type": "function", "function": t} for t in TOOL_SCHEMAS]
