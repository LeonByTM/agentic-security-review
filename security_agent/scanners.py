"""Bandit and Semgrep adapters, normalization and deduplication (SEC-001, SEC-002, SEC-004).

Rules:
  * explicit argv, no shell, bounded by timeouts;
  * raw output is preserved next to the run results;
  * a scanner that fails to run or returns unparseable output is a *tool error*
    (`ScannerRun.ok == False`), never "no findings".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .config import CUSTOM_RULES_DIR, Settings
from .findings import Category, Confidence, Finding, FindingSource, ScannerRun, Severity
from .snapshot import Snapshot

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCAL_STOCK_RULES = PROJECT_ROOT / ".cache" / "semgrep-rules" / "python"

BANDIT_CATEGORY = {
    "B608": Category.SQL_INJECTION,
    "B602": Category.COMMAND_INJECTION, "B603": Category.COMMAND_INJECTION,
    "B604": Category.COMMAND_INJECTION, "B605": Category.COMMAND_INJECTION,
    "B606": Category.COMMAND_INJECTION, "B607": Category.COMMAND_INJECTION,
    "B609": Category.COMMAND_INJECTION, "B404": Category.COMMAND_INJECTION,
    "B301": Category.DESERIALIZATION, "B302": Category.DESERIALIZATION,
    "B403": Category.DESERIALIZATION, "B506": Category.DESERIALIZATION,
    "B614": Category.DESERIALIZATION,
    "B102": Category.CODE_EXECUTION, "B307": Category.CODE_EXECUTION,
    "B105": Category.HARDCODED_SECRET, "B106": Category.HARDCODED_SECRET,
    "B107": Category.HARDCODED_SECRET,
    "B501": Category.TLS_VERIFICATION, "B502": Category.TLS_VERIFICATION,
    "B503": Category.TLS_VERIFICATION, "B504": Category.TLS_VERIFICATION,
    "B311": Category.INSECURE_RANDOMNESS,
    "B303": Category.WEAK_CRYPTO, "B304": Category.WEAK_CRYPTO, "B305": Category.WEAK_CRYPTO,
    "B324": Category.WEAK_CRYPTO, "B413": Category.WEAK_CRYPTO,
    "B201": Category.DEBUG_MODE,
    "B310": Category.SSRF,
    "B701": Category.XSS, "B702": Category.XSS, "B703": Category.XSS,
}

CWE_CATEGORY = {
    "22": Category.PATH_TRAVERSAL, "23": Category.PATH_TRAVERSAL, "73": Category.PATH_TRAVERSAL,
    "89": Category.SQL_INJECTION, "78": Category.COMMAND_INJECTION, "77": Category.COMMAND_INJECTION,
    "330": Category.INSECURE_RANDOMNESS, "338": Category.INSECURE_RANDOMNESS,
    "639": Category.IDOR, "862": Category.IDOR, "863": Category.IDOR, "285": Category.IDOR,
    "502": Category.DESERIALIZATION, "798": Category.HARDCODED_SECRET, "259": Category.HARDCODED_SECRET,
    "295": Category.TLS_VERIFICATION, "327": Category.WEAK_CRYPTO, "328": Category.WEAK_CRYPTO,
    "916": Category.WEAK_CRYPTO, "94": Category.CODE_EXECUTION, "95": Category.CODE_EXECUTION,
    "918": Category.SSRF, "79": Category.XSS, "489": Category.DEBUG_MODE, "215": Category.DEBUG_MODE,
}

SEV = {"LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM, "HIGH": Severity.HIGH,
       "INFO": Severity.INFO, "WARNING": Severity.MEDIUM, "ERROR": Severity.HIGH,
       "CRITICAL": Severity.CRITICAL}
CONF = {"LOW": Confidence.LOW, "MEDIUM": Confidence.MEDIUM, "HIGH": Confidence.HIGH}


def _tool_path(name: str) -> str | None:
    # Prefer the executable next to the running interpreter (Conda env / venv).
    candidate = Path(sys.executable).parent / name
    if candidate.exists():
        return str(candidate)
    return shutil.which(name)


def _scanner_env() -> dict[str, str]:
    env = dict(os.environ)
    # Never hand model or GitHub credentials to scanner subprocesses.
    for k in list(env):
        if k in ("OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN") or k.endswith("_API_KEY"):
            env.pop(k)
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    return env


def _version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=_scanner_env())
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0].strip() if text else None
    except Exception:
        return None


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except Exception:
        return p.as_posix().lstrip("./")


def run_bandit(snapshot: Snapshot, settings: Settings, raw_dir: Path | None) -> tuple[ScannerRun, list[Finding]]:
    exe = _tool_path("bandit")
    root = snapshot.path
    if not exe:
        return ScannerRun(tool="bandit", ok=False, error="bandit executable not found"), []
    cmd = [exe, "-r", str(root), "-f", "json", "-q"]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.limits.scanner_timeout_s,
                              env=_scanner_env(), check=False)
    except subprocess.TimeoutExpired:
        return ScannerRun(tool="bandit", ok=False, command=cmd, error="timeout",
                          elapsed_s=round(time.monotonic() - t0, 3)), []
    elapsed = round(time.monotonic() - t0, 3)
    raw_file = None
    if raw_dir is not None:
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_file = raw_dir / "bandit.json"
        raw_file.write_text(proc.stdout or "")
    run = ScannerRun(tool="bandit", label="stock", version=_version([exe, "--version"]), command=cmd,
                     ok=False, elapsed_s=elapsed, raw_output_file=str(raw_file) if raw_file else None)
    if proc.returncode not in (0, 1):
        run.error = f"exit code {proc.returncode}: {(proc.stderr or '')[-500:]}"
        return run, []
    try:
        data = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        run.error = f"unparseable output: {exc}"
        return run, []
    run.ok = True
    results = data.get("results", [])
    run.raw_result_count = len(results)
    run.parse_errors = [f"{_rel(e.get('filename', ''), root)}: {e.get('reason', '')}" for e in data.get("errors", [])]
    run.scanned_paths = len(data.get("metrics", {})) - 1 if "metrics" in data else None
    findings: list[Finding] = []
    for r in results:
        test_id = r.get("test_id", "")
        start = int(r.get("line_number") or 1)
        lines = r.get("line_range") or [start]
        try:
            findings.append(Finding(
                category=BANDIT_CATEGORY.get(test_id, Category.OTHER),
                title=f"{test_id} {r.get('test_name', '')}".strip(),
                description=r.get("issue_text", ""),
                path=_rel(r.get("filename", ""), root),
                start_line=start,
                end_line=max(start, int(max(lines))),
                source=FindingSource.BANDIT,
                rule_id=test_id,
                cwe=f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe", {}).get("id") else None,
                scanner_severity=SEV.get(str(r.get("issue_severity", "")).upper()),
                severity=SEV.get(str(r.get("issue_severity", "")).upper(), Severity.MEDIUM),
                confidence=CONF.get(str(r.get("issue_confidence", "")).upper(), Confidence.LOW),
                recommendation=r.get("more_info", ""),
            ))
        except Exception as exc:  # malformed scanner record
            run.parse_errors.append(f"normalization error: {exc}")
    return run, findings


def resolve_semgrep_configs(settings: Settings) -> list[tuple[str, list[str]]]:
    """Return [(label, [configs...])]. Stock and custom rules are run and reported separately."""
    groups: list[tuple[str, list[str]]] = []
    if settings.semgrep_configs:
        groups.append(("stock", list(settings.semgrep_configs)))
    elif LOCAL_STOCK_RULES.is_dir():
        groups.append(("stock", [str(LOCAL_STOCK_RULES)]))
    else:
        groups.append(("stock", ["p/python"]))  # requires network access to the Semgrep registry
    if settings.custom_semgrep_rules and CUSTOM_RULES_DIR.is_dir():
        groups.append(("custom", [str(CUSTOM_RULES_DIR)]))
    return groups


def _semgrep_category(result: dict) -> Category:
    meta = (result.get("extra") or {}).get("metadata") or {}
    cwes = meta.get("cwe") or []
    if isinstance(cwes, str):
        cwes = [cwes]
    for c in cwes:
        num = "".join(ch for ch in str(c).split(":")[0] if ch.isdigit())
        if num in CWE_CATEGORY:
            return CWE_CATEGORY[num]
    rid = result.get("check_id", "").lower()
    for needle, cat in (("path-traversal", Category.PATH_TRAVERSAL), ("sql", Category.SQL_INJECTION),
                        ("subprocess", Category.COMMAND_INJECTION), ("random", Category.INSECURE_RANDOMNESS),
                        ("pickle", Category.DESERIALIZATION), ("eval", Category.CODE_EXECUTION)):
        if needle in rid:
            return cat
    return Category.OTHER


def run_semgrep(snapshot: Snapshot, settings: Settings, raw_dir: Path | None) -> tuple[list[ScannerRun], list[Finding]]:
    if settings.semgrep_via_mcp:  # optional path (D-004 note); the default CLI path below is unchanged
        from .semgrep_mcp import run_semgrep_mcp
        return run_semgrep_mcp(snapshot, settings, raw_dir)
    return run_semgrep_cli(snapshot, settings, raw_dir)


def run_semgrep_cli(snapshot: Snapshot, settings: Settings, raw_dir: Path | None
                    ) -> tuple[list[ScannerRun], list[Finding]]:
    exe = _tool_path("semgrep")
    root = snapshot.path
    runs: list[ScannerRun] = []
    findings: list[Finding] = []
    groups = resolve_semgrep_configs(settings)
    if not exe:
        return [ScannerRun(tool="semgrep", label=label, configs=cfgs, ok=False,
                           error="semgrep executable not found") for label, cfgs in groups], []
    version = _version([exe, "--version"])
    for label, cfgs in groups:
        cmd = [exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
               "--timeout", "30", "--max-target-bytes", str(settings.limits.max_file_bytes)]
        for c in cfgs:
            cmd += ["--config", c]
        cmd.append(str(root))
        t0 = time.monotonic()
        run = ScannerRun(tool="semgrep", label=label, version=version, command=cmd, configs=cfgs, ok=False)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.limits.scanner_timeout_s,
                                  env=_scanner_env(), check=False, cwd=str(root.parent))
        except subprocess.TimeoutExpired:
            run.error, run.elapsed_s = "timeout", round(time.monotonic() - t0, 3)
            runs.append(run)
            continue
        run.elapsed_s = round(time.monotonic() - t0, 3)
        if raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            raw_file = raw_dir / f"semgrep-{label}.json"
            raw_file.write_text(proc.stdout or "")
            run.raw_output_file = str(raw_file)
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            run.error = f"exit code {proc.returncode}; unparseable output: {(proc.stderr or '')[-500:]}"
            runs.append(run)
            continue
        errors = data.get("errors", [])
        fatal = [e for e in errors if str(e.get("level", "")).lower() == "error" and not e.get("path")]
        if proc.returncode not in (0, 1) or fatal:
            msgs = "; ".join(str(e.get("message", e))[:200] for e in (fatal or errors)[:3])
            run.error = f"exit code {proc.returncode}: {msgs or (proc.stderr or '')[-300:]}"
            runs.append(run)
            continue
        run.ok = True
        run.parse_errors = [f"{_rel(e.get('path', ''), root)}: {str(e.get('message', ''))[:200]}"
                            for e in errors if e.get("path")]
        scanned = (data.get("paths") or {}).get("scanned")
        run.scanned_paths = len(scanned) if isinstance(scanned, list) else None
        results = data.get("results", [])
        run.raw_result_count = len(results)
        findings += semgrep_results_to_findings(results, label, lambda p: _rel(p, root), run.parse_errors)
        runs.append(run)
    return runs, findings


def semgrep_results_to_findings(results: list[dict], label: str, path_of, parse_errors: list[str]) -> list[Finding]:
    """Normalize Semgrep JSON results (shared by the direct CLI path and the optional MCP path)."""
    findings: list[Finding] = []
    for r in results:
        extra = r.get("extra") or {}
        rule = r.get("check_id", "semgrep")
        if "semgrep-rules." in rule:  # local rule checkout: drop the filesystem prefix
            rule = rule.split("semgrep-rules.", 1)[1]
        if label.startswith("custom"):
            rule = "custom:" + rule.split(".")[-1]
        try:
            start = int((r.get("start") or {}).get("line") or 1)
            end = int((r.get("end") or {}).get("line") or start)
            sev = SEV.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM)
            findings.append(Finding(
                category=_semgrep_category(r),
                title=rule.split(".")[-1].replace("-", " ")[:200] or "semgrep finding",
                description=str(extra.get("message", ""))[:4000],
                path=path_of(r.get("path", "")),
                start_line=start,
                end_line=max(start, end),
                source=FindingSource.SEMGREP,
                rule_id=rule,
                scanner_severity=sev,
                severity=sev,
                confidence=CONF.get(str((extra.get("metadata") or {}).get("confidence", "")).upper(),
                                    Confidence.MEDIUM),
            ))
        except Exception as exc:
            parse_errors.append(f"normalization error: {exc}")
    return findings


def deduplicate(findings: list[Finding], line_tolerance: int = 1) -> list[Finding]:
    """Merge findings that share path and category and have overlapping/adjacent line ranges.

    The first finding (stable order: bandit, then semgrep, by path/line) is kept; others
    are recorded in `also_reported_by`.
    """
    ordered = sorted(findings, key=lambda f: (f.path, f.category.value, f.start_line, f.source.value,
                                              f.rule_id or ""))
    kept: list[Finding] = []
    for f in ordered:
        merged = False
        for k in kept:
            if (k.path == f.path and k.category == f.category and f.category != Category.OTHER
                    and f.start_line <= k.end_line + line_tolerance
                    and k.start_line <= f.end_line + line_tolerance):
                tag = f"{f.source.value}:{f.rule_id}"
                if tag not in k.also_reported_by:
                    k.also_reported_by.append(tag)
                merged = True
                break
            if (k.path == f.path and k.rule_id == f.rule_id and k.start_line == f.start_line):
                merged = True
                break
        if not merged:
            kept.append(f)
    return kept


def run_scanners(snapshot: Snapshot, settings: Settings, raw_dir: Path | None = None
                 ) -> tuple[list[ScannerRun], list[Finding], list[Finding]]:
    """Run all scanners. Returns (runs, raw_normalized_findings, deduplicated_findings)."""
    b_run, b_findings = run_bandit(snapshot, settings, raw_dir)
    s_runs, s_findings = run_semgrep(snapshot, settings, raw_dir)
    raw = b_findings + s_findings
    return [b_run, *s_runs], raw, deduplicate([f.model_copy(deep=True) for f in raw])
