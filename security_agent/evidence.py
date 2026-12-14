"""Evidence validation against the actual snapshot (SEC-008).

A quote is accepted only if, after whitespace normalization, it occurs within the
cited line range (with a small tolerance) of the cited file in the snapshot.
"""

from __future__ import annotations

import re
from pathlib import Path

from .findings import Evidence, EvidenceStatus, Finding, InvestigationStatus
from .safety import PathViolation, redact, resolve_under

LINE_TOLERANCE = 2
_LINE_PREFIX = re.compile(r"^\s*\d+:\s?", re.MULTILINE)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def check_evidence(root: Path, ev: Evidence, files: set[str] | None = None) -> tuple[bool, str]:
    try:
        full = resolve_under(root, ev.path)
    except PathViolation as exc:
        return False, str(exc)
    if files is not None and ev.path not in files:
        return False, "file not in snapshot"
    if not full.is_file():
        return False, "file does not exist in snapshot"
    lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
    if ev.start_line > len(lines) or ev.end_line > len(lines) + LINE_TOLERANCE:
        return False, f"line range {ev.start_line}-{ev.end_line} outside file ({len(lines)} lines)"
    quote = _LINE_PREFIX.sub("", ev.quote) if re.match(r"^\s*\d+:", ev.quote or "") else (ev.quote or "")
    q = _norm(quote)
    if not q:
        return False, "empty quote"
    lo = max(1, ev.start_line - LINE_TOLERANCE)
    hi = min(len(lines), ev.end_line + LINE_TOLERANCE)
    window = "\n".join(lines[lo - 1:hi])
    if q in _norm(window) or q in _norm(redact(window)):
        return True, "ok"
    return False, "quote not found at cited lines"


def validate_finding(root: Path, finding: Finding, files: set[str] | None = None) -> Finding:
    """Validate every evidence item; drop unsupported ones and downgrade unsupported confirmations."""
    notes = []
    if files is not None and finding.path not in files:
        notes.append(f"primary path {finding.path} not in snapshot")
    valid: list[Evidence] = []
    for ev in finding.evidence:
        ok, why = check_evidence(root, ev, files)
        if ok:
            valid.append(ev.model_copy(update={"status": EvidenceStatus.VALID}))
        else:
            notes.append(f"evidence {ev.path}:{ev.start_line}-{ev.end_line} rejected ({why})")
    finding.evidence = valid
    if finding.evidence and not notes:
        finding.evidence_status = EvidenceStatus.VALID
    elif notes or not finding.evidence:
        finding.evidence_status = EvidenceStatus.INVALID if notes else EvidenceStatus.NOT_CHECKED
    if finding.status == InvestigationStatus.CONFIRMED and not valid:
        finding.status = InvestigationStatus.UNCERTAIN
        notes.append("downgraded from confirmed to uncertain: no validated source evidence")
    if notes:
        finding.limitations = (finding.limitations + " | " if finding.limitations else "") + "; ".join(notes)
        finding.limitations = finding.limitations[:1500]
    return finding
