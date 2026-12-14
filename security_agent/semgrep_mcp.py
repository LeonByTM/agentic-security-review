"""Optional Semgrep path through Semgrep's own MCP server (`semgrep mcp`, stdio) — lecturer's tooling suggestion.

Enabled with `SEMGREP_VIA_MCP=true`; the default remains the direct CLI path (`scanners.run_semgrep_cli`), which the
frozen evaluation used. Design:

* The client starts `semgrep mcp` as a subprocess over stdio with the scrubbed scanner environment (no API keys),
  `SEMGREP_SEND_METRICS=off` and `SEMGREP_MCP_DISABLE_TRACING=true` (the server otherwise exports traces).
* It lists the server's tools and uses `semgrep_scan_with_custom_rule`, the only scan tool that takes rules: the
  plain `semgrep_scan` tool always uses the registry default (`auto`), which needs network and metrics and would
  not match the pinned rules. The SAME rule configs as the CLI path (pinned local stock rules, optional custom
  rules) are merged into one YAML document; rule ids are prefixed exactly as the CLI prefixes them, so rule ids
  and categories line up.
* File contents are sent as `code_files` with their snapshot-relative paths (regular files only, size-limited).
* Any failure (no `mcp` package, server error, timeout, a registry config that cannot be expressed as local YAML)
  falls back to the CLI path for that run and records why in `ScannerRun.parse_errors`; never "no findings".
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from .config import Settings
from .findings import Finding, ScannerRun
from .scanners import (_scanner_env, _tool_path, _version, resolve_semgrep_configs, run_semgrep_cli,
                       semgrep_results_to_findings)
from .snapshot import Snapshot

SCAN_TOOL = "semgrep_scan_with_custom_rule"
MAX_TOTAL_BYTES = 5_000_000


class McpUnavailable(RuntimeError):
    """The MCP path cannot be used for this run (reason in the message)."""


def _rule_files(config: str) -> list[Path]:
    p = Path(config)
    if p.is_file() and p.suffix in (".yml", ".yaml"):
        return [p]
    if p.is_dir():
        return sorted(f for f in p.rglob("*") if f.suffix in (".yml", ".yaml") and f.is_file()
                      and not f.name.endswith((".test.yaml", ".test.yml")))
    raise McpUnavailable(f"config {config!r} is not a local rule file or directory (registry configs need the CLI)")


def _cli_prefix(rule_file: Path) -> str:
    """The dotted prefix the Semgrep CLI puts before a rule id for a rule file (its directory path)."""
    parts = [x for x in rule_file.resolve().parent.parts if x not in ("/", "")]
    return ".".join(parts)


def merged_rules_yaml(configs: list[str]) -> tuple[str, int]:
    """One YAML document with all rules of `configs`, ids prefixed like the CLI does. Returns (yaml, n_rules)."""
    import yaml

    rules = []
    for cfg in configs:
        for f in _rule_files(cfg):
            try:
                doc = yaml.safe_load(f.read_text(encoding="utf-8"))
            except (yaml.YAMLError, OSError, UnicodeDecodeError):
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
                continue
            prefix = _cli_prefix(f)
            for r in doc["rules"]:
                if isinstance(r, dict) and r.get("id"):
                    rules.append({**r, "id": f"{prefix}.{r['id']}"})
    if not rules:
        raise McpUnavailable("no rules found in the configured rule sets")
    return yaml.safe_dump({"rules": rules}, sort_keys=False), len(rules)


def code_files(snapshot: Snapshot, max_file_bytes: int) -> list[dict]:
    root = snapshot.path
    files, total = [], 0
    for rel in snapshot.files:
        if not rel.endswith(".py"):
            continue
        p = root / rel
        if p.is_symlink() or not p.is_file():
            continue
        size = p.stat().st_size
        if size > max_file_bytes:
            continue
        total += size
        if total > MAX_TOTAL_BYTES:
            raise McpUnavailable("snapshot too large for the MCP content upload")
        files.append({"path": rel, "content": p.read_text(encoding="utf-8", errors="replace")})
    if not files:
        raise McpUnavailable("no Python files to scan")
    return files


async def _call_scan(exe: str, rule_yaml: str, files: list[dict], timeout_s: int) -> dict:
    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise McpUnavailable(f"python package 'mcp' not installed: {exc}") from exc
    env = {**_scanner_env(), "SEMGREP_SEND_METRICS": "off", "SEMGREP_MCP_DISABLE_TRACING": "true"}
    params = StdioServerParameters(command=exe, args=["mcp"], env=env)

    async def go() -> dict:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                names = {t.name for t in (await session.list_tools()).tools}
                if SCAN_TOOL not in names:
                    raise McpUnavailable(f"server has no {SCAN_TOOL!r} tool (has: {sorted(names)})")
                res = await session.call_tool(SCAN_TOOL, {"code_files": files, "rule": rule_yaml})
                if getattr(res, "isError", False):
                    text = " ".join(getattr(c, "text", "") for c in res.content)[:300]
                    raise McpUnavailable(f"MCP scan tool error: {text}")
                if getattr(res, "structuredContent", None):
                    return res.structuredContent
                text = "".join(getattr(c, "text", "") for c in res.content)
                return json.loads(text)

    return await asyncio.wait_for(go(), timeout=timeout_s)


def _scan_via_mcp(exe: str, rule_yaml: str, files: list[dict], timeout_s: int) -> dict:
    try:
        return asyncio.run(_call_scan(exe, rule_yaml, files, timeout_s))
    except McpUnavailable:
        raise
    except (asyncio.TimeoutError, TimeoutError) as exc:
        raise McpUnavailable("MCP scan timed out") from exc
    except Exception as exc:  # server crash, protocol error, running inside an event loop, bad JSON ...
        raise McpUnavailable(f"MCP call failed: {type(exc).__name__}: {str(exc)[:200]}") from exc


def run_semgrep_mcp(snapshot: Snapshot, settings: Settings, raw_dir: Path | None
                    ) -> tuple[list[ScannerRun], list[Finding]]:
    exe = _tool_path("semgrep")
    if not exe:
        return run_semgrep_cli(snapshot, settings, raw_dir)
    version = _version([exe, "--version"])
    runs: list[ScannerRun] = []
    findings: list[Finding] = []
    for label, cfgs in resolve_semgrep_configs(settings):
        t0 = time.monotonic()
        run = ScannerRun(tool="semgrep", label=f"{label}-mcp", version=version,
                         command=[exe, "mcp", f"tool={SCAN_TOOL}"], configs=cfgs, ok=False)
        try:
            rule_yaml, n_rules = merged_rules_yaml(cfgs)
            files = code_files(snapshot, settings.limits.max_file_bytes)
            data = _scan_via_mcp(exe, rule_yaml, files, settings.limits.scanner_timeout_s)
        except McpUnavailable as exc:
            # Fall back to the direct CLI for this rule group, and say so.
            fb_runs, fb_findings = run_semgrep_cli(snapshot, _only_group(settings, label), raw_dir)
            for r in fb_runs:
                r.parse_errors.insert(0, f"semgrep MCP path unavailable ({exc}); used the direct CLI instead")
            runs += fb_runs
            findings += fb_findings
            continue
        run.elapsed_s = round(time.monotonic() - t0, 3)
        if raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            raw = raw_dir / f"semgrep-{label}-mcp.json"
            raw.write_text(json.dumps(data))
            run.raw_output_file = str(raw)
        errors = data.get("errors", []) or []
        fatal = [e for e in errors if str(e.get("level", "")).lower() == "error" and not e.get("path")]
        if fatal:
            run.error = "; ".join(str(e.get("message", e))[:200] for e in fatal[:3])
            runs.append(run)
            continue
        run.ok = True
        sent = {f["path"] for f in files}
        all_results = data.get("results", []) or []
        # The server writes rule.yaml into the same temp dir it scans: drop matches outside the files we sent.
        results = [r for r in all_results if _mcp_path(str(r.get("path", ""))) in sent]
        run.raw_result_count = len(results)
        run.scanned_paths = len(files)
        run.parse_errors = [f"MCP: {n_rules} rules sent; {len(all_results) - len(results)} result(s) outside the "
                            "sent files ignored"] + [
            f"{e.get('path', '')}: {str(e.get('message', ''))[:200]}" for e in errors if e.get("path")]
        findings += semgrep_results_to_findings(results, label, _mcp_path, run.parse_errors)
        runs.append(run)
    return runs, findings


def _mcp_path(path: str) -> str:
    """The server writes files into a temp dir (…/semgrep_scan_xxx/<rel>); map back to the relative path."""
    p = Path(path)
    for i, part in enumerate(p.parts):
        if part.startswith("semgrep_scan_"):
            return Path(*p.parts[i + 1:]).as_posix()
    return p.as_posix().lstrip("./")


def _only_group(settings: Settings, label: str) -> Settings:
    from dataclasses import replace
    if label == "custom":  # CLI path: stock group always runs; keep it to the custom group by its own config
        return replace(settings, semgrep_via_mcp=False)
    return replace(settings, semgrep_via_mcp=False, custom_semgrep_rules=False)
