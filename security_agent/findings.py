"""Strict structured schemas for findings and run results (SEC-003).

A `Finding` that passes validation here is *structurally* valid. Whether its
evidence actually exists in the snapshot is checked separately by
`security_agent.evidence.validate_finding` (SEC-008).
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0"


class Category(str, Enum):
    IDOR = "missing_object_authorization"
    PATH_TRAVERSAL = "path_traversal"
    INSECURE_RANDOMNESS = "insecure_randomness"
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    CODE_EXECUTION = "code_execution"
    DESERIALIZATION = "unsafe_deserialization"
    HARDCODED_SECRET = "hardcoded_secret"
    TLS_VERIFICATION = "tls_verification_disabled"
    WEAK_CRYPTO = "weak_crypto"
    DEBUG_MODE = "debug_mode"
    SSRF = "ssrf"
    XSS = "xss"
    OTHER = "other"


CATEGORY_CWE = {
    Category.IDOR: "CWE-639",
    Category.PATH_TRAVERSAL: "CWE-22",
    Category.INSECURE_RANDOMNESS: "CWE-330",
    Category.SQL_INJECTION: "CWE-89",
    Category.COMMAND_INJECTION: "CWE-78",
    Category.CODE_EXECUTION: "CWE-95",
    Category.DESERIALIZATION: "CWE-502",
    Category.HARDCODED_SECRET: "CWE-798",
    Category.TLS_VERIFICATION: "CWE-295",
    Category.WEAK_CRYPTO: "CWE-327",
    Category.DEBUG_MODE: "CWE-489",
    Category.SSRF: "CWE-918",
    Category.XSS: "CWE-79",
}

PRIMARY_CATEGORIES = (Category.IDOR, Category.PATH_TRAVERSAL)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class InvestigationStatus(str, Enum):
    CONFIRMED = "confirmed"  # evidence supports the vulnerability (not proof of exploitability)
    DISMISSED = "dismissed"  # evidence indicates it is not a vulnerability
    UNCERTAIN = "uncertain"  # insufficient context to decide
    NOT_INVESTIGATED = "not_investigated"  # raw scanner output, no agent review


class FindingSource(str, Enum):
    BANDIT = "bandit"
    SEMGREP = "semgrep"
    AGENT_DISCOVERY = "agent_discovery"
    LLM_REVIEW = "llm_review"


class EvidenceStatus(str, Enum):
    NOT_CHECKED = "not_checked"
    VALID = "valid"
    INVALID = "invalid"


class VerificationStatus(str, Enum):
    NOT_APPLICABLE = "not_applicable"
    NOT_VERIFIED = "not_verified"
    VERIFIED = "verified"
    FAILED = "failed"


_SAFE_PATH = re.compile(r"^[A-Za-z0-9_\-./ ]+$")


def validate_relative_path(value: str) -> str:
    value = value.replace("\\", "/").strip()
    if not value or value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise ValueError("path must be relative to the snapshot root")
    parts = PurePosixPath(value).parts
    if any(p in ("..", "") for p in parts):
        raise ValueError("path must not contain '..'")
    if not _SAFE_PATH.match(value):
        raise ValueError("path contains unsupported characters")
    return str(PurePosixPath(value))


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    quote: str = Field(default="", max_length=4000, description="Exact source text from the snapshot")
    note: str = Field(default="", max_length=500)
    status: EvidenceStatus = EvidenceStatus.NOT_CHECKED

    @field_validator("path")
    @classmethod
    def _v_path(cls, v: str) -> str:
        return validate_relative_path(v)

    @model_validator(mode="after")
    def _range(self):
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self


class ToolCallRecord(BaseModel):
    """Investigation trace entry: tool name, arguments and evidence references.
    Never stores private model reasoning."""

    model_config = ConfigDict(extra="forbid")

    step: int
    tool: str
    arguments: dict
    ok: bool
    summary: str = Field(default="", max_length=500)
    evidence_refs: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = ""
    category: Category
    cwe: str | None = None
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: list[Evidence] = Field(default_factory=list)
    related_files: list[str] = Field(default_factory=list)
    source: FindingSource
    rule_id: str | None = None
    also_reported_by: list[str] = Field(default_factory=list)  # dedup merges (tool:rule)
    scanner_severity: Severity | None = None  # as reported by a scanner
    severity: Severity = Severity.MEDIUM  # independently assessed risk
    confidence: Confidence = Confidence.LOW
    status: InvestigationStatus = InvestigationStatus.NOT_INVESTIGATED
    impact: str = Field(default="", max_length=1500)
    rationale: str = Field(default="", max_length=3000)
    recommendation: str = Field(default="", max_length=2000)
    patch: str | None = None
    verification_status: VerificationStatus = VerificationStatus.NOT_APPLICABLE
    limitations: str = Field(default="", max_length=1500)
    evidence_status: EvidenceStatus = EvidenceStatus.NOT_CHECKED
    trace: list[ToolCallRecord] = Field(default_factory=list)
    candidate_id: str | None = None

    @field_validator("path")
    @classmethod
    def _v_path(cls, v: str) -> str:
        return validate_relative_path(v)

    @field_validator("related_files")
    @classmethod
    def _related(cls, v: list[str]) -> list[str]:
        return [validate_relative_path(p) for p in v]

    @model_validator(mode="after")
    def _finalize(self):
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        if self.cwe is None:
            self.cwe = CATEGORY_CWE.get(self.category)
        if not self.id:
            self.id = stable_finding_id(self)
        return self


def stable_finding_id(f: Finding) -> str:
    key = f"{f.source.value}|{f.category.value}|{f.path}|{f.start_line}|{f.rule_id or ''}"
    return "F-" + hashlib.sha256(key.encode()).hexdigest()[:12]


class ScannerRun(BaseModel):
    """Outcome of one scanner execution. `ok=False` is a tool error, never 'no findings'."""

    tool: Literal["bandit", "semgrep"]
    label: str = ""  # e.g. "stock" or "custom" rule set (reported separately)
    version: str | None = None
    command: list[str] = Field(default_factory=list)
    configs: list[str] = Field(default_factory=list)
    ok: bool
    error: str | None = None
    elapsed_s: float = 0.0
    raw_result_count: int = 0
    raw_output_file: str | None = None
    scanned_paths: int | None = None
    parse_errors: list[str] = Field(default_factory=list)


class Usage(BaseModel):
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    llm_calls: int = 0
    tool_calls: int = 0
    cost_usd: float | None = None
    cost_kind: Literal["unknown", "estimated", "actual", "zero_mock", "zero_local"] = "unknown"

    def add(self, prompt: int | None, completion: int | None) -> None:
        self.llm_calls += 1
        if prompt is not None:
            self.prompt_tokens = (self.prompt_tokens or 0) + prompt
        if completion is not None:
            self.completion_tokens = (self.completion_tokens or 0) + completion
        if prompt is not None or completion is not None:
            self.total_tokens = (self.prompt_tokens or 0) + (self.completion_tokens or 0)


class Coverage(BaseModel):
    files_in_scope: int = 0
    files_scanned: int = 0
    files_skipped: list[dict] = Field(default_factory=list)
    candidates_total: int = 0
    candidates_investigated: int = 0
    candidates_skipped: int = 0
    context_files: list[str] = Field(default_factory=list)  # mode B
    context_truncated: bool = False
    stop_reasons: dict[str, int] = Field(default_factory=dict)


RunStatus = Literal["completed", "partial", "failed", "blocked"]
Mode = Literal["scanner", "llm", "combined"]


class RunResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    run_id: str
    mode: Mode
    status: RunStatus
    status_detail: str = ""
    snapshot: dict
    started_at: str
    finished_at: str
    elapsed_s: float
    config: dict
    model: dict | None = None
    scanners: list[ScannerRun] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    rejected_findings: list[dict] = Field(default_factory=list)
    coverage: Coverage = Field(default_factory=Coverage)
    usage: Usage = Field(default_factory=Usage)
    errors: list[str] = Field(default_factory=list)
    illustrative: bool = False  # true for mock-provider output: NOT a real model result

    @property
    def finding_count(self) -> int | None:
        """None when the run did not complete: a failed run is never 'zero findings'."""
        if self.status in ("failed", "blocked"):
            return None
        return len(self.findings)
