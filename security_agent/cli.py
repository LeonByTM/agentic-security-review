"""Command-line interface (reusable execution interface for all integrations).

Examples:
    python -m security_agent examples/demo_invoice_app --mode scanner
    python -m security_agent examples/demo_invoice_app --mode combined          # LLM_PROVIDER from env (default mock)
    python -m security_agent examples/demo_invoice_app --mode all --out evaluation/results/demo
    python -m security_agent --github https://github.com/OWNER/REPO --pr 12 --mode scanner
    python -m security_agent check                                               # environment self-check (SEC-001)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import Settings
from .snapshot import IntakeError, snapshot_github, snapshot_local

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STORE = PROJECT_ROOT / ".devstate" / "snapshots"
DEFAULT_OUT = PROJECT_ROOT / ".devstate" / "runs"


def _load_dotenv() -> None:
    env_file = PROJECT_ROOT / ".env"
    if env_file.is_file():
        try:
            from dotenv import load_dotenv

            load_dotenv(env_file, override=False)
        except (ImportError, OSError):  # OSError: .env unreadable (e.g. devtools verification sandbox)
            pass


def cmd_check(settings: Settings) -> int:
    from .scanners import LOCAL_STOCK_RULES, _tool_path, _version, resolve_semgrep_configs

    report = {"python": sys.version.split()[0]}
    for tool in ("bandit", "semgrep"):
        exe = _tool_path(tool)
        report[tool] = _version([exe, "--version"]) if exe else "NOT FOUND"
    report["semgrep_rule_groups"] = resolve_semgrep_configs(settings)
    report["local_stock_rules_present"] = LOCAL_STOCK_RULES.is_dir()
    allowed, reason = settings.model_gate()
    report["llm"] = {**settings.public_dict(), "model_calls_allowed": allowed, "gate_reason": reason}
    report["llm"].pop("limits", None)
    print(json.dumps(report, indent=2, default=str))
    print("\nNo model request was sent. Use `--probe-model` to send one tiny request (only if permitted).")
    return 0


def cmd_probe(settings: Settings) -> int:
    from .llm import LLMError, ModelBlocked, make_backend

    try:
        backend = make_backend(settings)
        resp = backend.chat([{"role": "user", "content": "Reply with the single word: ok"}])
    except (ModelBlocked, LLMError) as exc:
        print(f"model probe failed/blocked: {exc}")
        return 2
    print(json.dumps({"backend": backend.info(), "reply": (resp.content or "")[:100],
                      "prompt_tokens": resp.prompt_tokens, "completion_tokens": resp.completion_tokens}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "check":
        p = argparse.ArgumentParser(prog="security_agent check")
        p.add_argument("--probe-model", action="store_true", help="send one tiny request to the configured model")
        a = p.parse_args(argv[1:])
        s = Settings.from_env()
        return cmd_probe(s) if a.probe_model else cmd_check(s)

    p = argparse.ArgumentParser(prog="security_agent", description="Agentic Python security review")
    p.add_argument("path", nargs="?", help="authorized local repository folder")
    p.add_argument("--github", help="approved https://github.com/OWNER/REPO URL (see APPROVED_GITHUB_REPOS)")
    p.add_argument("--ref", help="branch, tag or commit to fetch (GitHub)")
    p.add_argument("--pr", type=int, help="pull request number (GitHub)")
    p.add_argument("--mode", choices=["scanner", "llm", "combined", "all"], default="scanner")
    p.add_argument("--provider", choices=["mock", "openai_compatible"], help="override LLM_PROVIDER")
    p.add_argument("--out", type=Path, default=DEFAULT_OUT, help="results directory")
    p.add_argument("--store", type=Path, default=DEFAULT_STORE, help="snapshot store directory")
    p.add_argument("--json", action="store_true", help="print the result JSON to stdout")
    p.add_argument("--fail-on", choices=["none", "confirmed", "any"], default="none",
                   help="exit code 1 if confirmed (or any reported) findings exist; for CI gating")
    a = p.parse_args(argv)

    settings = Settings.from_env(provider=a.provider)
    try:
        if a.github:
            snap = snapshot_github(a.github, a.store, ref=a.ref, pr_number=a.pr, limits=settings.limits)
        elif a.path:
            snap = snapshot_local(a.path, a.store, settings.limits)
        else:
            p.error("give a local path or --github URL")
            return 2
    except IntakeError as exc:
        print(f"intake refused: {exc}", file=sys.stderr)
        return 2
    print(f"snapshot {snap.snapshot_id} commit={snap.commit or 'n/a'} files={len(snap.python_files)} py "
          f"skipped={len(snap.skipped)}", file=sys.stderr)

    from .pipeline import run_comparison, run_mode

    progress = lambda m: print(m, file=sys.stderr)  # noqa: E731
    if a.mode == "all":
        out = run_comparison(snap, settings, a.out, progress=progress)
        results = out["results"]
        print(f"comparison written to {out['comparison'].get('output_dir')}", file=sys.stderr)
        if a.json:
            print(json.dumps(out["comparison"], indent=2, default=str))
    else:
        res = run_mode(snap, a.mode, settings, a.out, progress=progress)
        results = {a.mode: res}
        print(f"result written to {a.out / res.run_id}", file=sys.stderr)
        if a.json:
            print(res.model_dump_json(indent=2))
    for m, r in results.items():
        n = "n/a" if r.finding_count is None else r.finding_count
        print(f"[{m}] status={r.status} findings={n}{' (MOCK/illustrative)' if r.illustrative else ''}", file=sys.stderr)
    if any(r.status in ("failed", "blocked") for r in results.values()):
        return 3
    if a.fail_on != "none":
        for r in results.values():
            for f in r.findings:
                if (a.fail_on == "any") or f.status.value == "confirmed":
                    return 1
    return 0
