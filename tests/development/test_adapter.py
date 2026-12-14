"""DEV-005: adapter tests. Offline: the Claude Code adapter runs against an injected fake runner."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from devtools.adapter import (AdapterError, ClaudeCodeAdapter, MockAdapter, SessionResult, SessionTask,
                              extract_json_object, scrubbed_env)

# Trimmed copy of the relevant lines of `claude --help` for Claude Code 2.1.345 (recorded 2026-12-14).
HELP_2_1_345 = """Usage: claude [options] [command] [prompt]
Options:
  --allowedTools, --allowed-tools <tools...>
  --disallowedTools, --disallowed-tools <tools...>
  --model <model>                       Model for the current session.
  --no-session-persistence              Don't save sessions to disk (only works with --print)
  --output-format <format>              Output format (only works with --print):
                                        "text" (default), "json" (single
                                        result), or "stream-json" (realtime
                                        streaming) (choices: "text", "json",
                                        "stream-json")
  --permission-mode <mode>              Permission mode to use for the session
                                        (choices: "acceptEdits", "auto",
                                        "bypassPermissions", "manual",
                                        "dontAsk", "plan")
  -p, --print                           Print response and exit (useful for pipes).
  --restricted                          Restricted mode: removes the built-in tools that run commands
  --strict-mcp-config                   Only use MCP servers from --mcp-config
  --tools <tools...>                    Built-in tools to make available
"""

# 2.1.346 additionally documents --max-budget-usd (required for allow_paid=True runs).
HELP_WITH_BUDGET = HELP_2_1_345 + "  --max-budget-usd <amount>             Maximum dollar amount to spend on API calls\n"

RESULT_PAYLOAD = {
    "type": "result", "subtype": "success", "is_error": False, "duration_ms": 4321, "num_turns": 3,
    "result": "Done.\n```json\n{\"changed\": [\"devtools/x.py\"]}\n```", "session_id": "abc",
    "total_cost_usd": 0, "usage": {"input_tokens": 1200, "output_tokens": 340},
}


class FakeRunner:
    """Records every call; answers --version/--help from fixtures and session calls from `session`."""

    def __init__(self, help_text=HELP_2_1_345, version="2.1.345 (Claude Code)", session=None):
        self.help_text, self.version, self.session = help_text, version, session
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        assert "shell" not in kw or kw["shell"] is False
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, 0, self.version, "")
        if argv[1:] == ["--help"]:
            return subprocess.CompletedProcess(argv, 0, self.help_text, "")
        if callable(self.session):
            return self.session(argv, **kw)
        return subprocess.CompletedProcess(argv, 0, json.dumps(self.session or RESULT_PAYLOAD), "")

    def session_calls(self):
        return [c for c in self.calls if c[0][1:] not in (["--version"], ["--help"])]


def task(tmp_path, **kw):
    base = dict(ticket_id="DEV-X", prompt="do it", allowed_paths=["devtools/"], workdir=tmp_path, model="sonnet")
    base.update(kw)
    return SessionTask(**base)


def adapter(runner, **kw):
    kw.setdefault("model", "sonnet")
    kw.setdefault("allowed_models", ("sonnet",))
    kw.setdefault("env_source", {"PATH": "/usr/bin", "HOME": "/home/u", "OPENAI_API_KEY": "sk-should-not-leak",
                                 "ANTHROPIC_API_KEY": "sk-ant-should-not-leak", "GITHUB_TOKEN": "ghp_x",
                                 "MY_SECRET_VALUE": "s", "CLAUDE_CODE_OAUTH_TOKEN": "oauth-sub"})
    return ClaudeCodeAdapter(runner=runner, **kw)


# ---- mock adapter ---------------------------------------------------------------------------------

def test_mock_adapter_is_deterministic_and_records_tasks(tmp_path):
    results = [SessionResult(ok=True, output_text="one"), SessionResult(ok=False, output_text="two", error="x")]

    def write(t):
        (t.workdir / "edited.txt").write_text(t.ticket_id)

    a = MockAdapter(results, on_run=write)
    r1, r2 = a.run(task(tmp_path)), a.run(task(tmp_path, ticket_id="DEV-Y"))
    assert (r1.output_text, r2.output_text, r2.ok) == ("one", "two", False)
    assert [t.ticket_id for t in a.tasks] == ["DEV-X", "DEV-Y"]
    assert (tmp_path / "edited.txt").read_text() == "DEV-Y"
    with pytest.raises(AdapterError):
        a.run(task(tmp_path))
    b = MockAdapter(lambda t: SessionResult(ok=True, output_text=t.prompt.upper()))
    assert b.run(task(tmp_path)).output_text == b.run(task(tmp_path)).output_text == "DO IT"


# ---- verify ----------------------------------------------------------------------------------------

def test_verify_parses_version_and_flags():
    r = FakeRunner()
    info = adapter(r).verify()
    assert info["version"] == "2.1.345" and info["headless"] is True
    for flag in ("--print", "--output-format", "--model", "--tools", "--allowedTools", "--disallowedTools",
                 "--permission-mode", "--no-session-persistence", "--strict-mcp-config", "--restricted"):
        assert info["flags"][flag] is True, flag
    assert info["flags"]["--max-turns"] is False  # not documented by 2.1.345
    assert all(c[1].get("timeout") for c in r.calls)


@pytest.mark.parametrize("drop", ["  -p, --print", "  --model <model>", "--disallowedTools, --disallowed-tools",
                                  "  --tools <tools...>", "  --permission-mode <mode>"])
def test_verify_fails_loudly_on_missing_flag(drop):
    help_text = "\n".join(line for line in HELP_2_1_345.splitlines() if drop not in line)
    with pytest.raises(AdapterError):
        adapter(FakeRunner(help_text=help_text)).verify()


def test_verify_fails_on_unparseable_version_and_missing_binary():
    with pytest.raises(AdapterError):
        adapter(FakeRunner(version="unknown")).verify()

    def missing(argv, **kw):
        raise FileNotFoundError(argv[0])

    with pytest.raises(AdapterError):
        adapter(missing).verify()


# ---- argv ------------------------------------------------------------------------------------------

def _value(argv, flag):
    return next(a.split("=", 1)[1] for a in argv if a.startswith(flag + "="))


def test_build_argv_read_only_vs_write(tmp_path):
    a = adapter(FakeRunner())
    ro = a.build_argv(task(tmp_path, read_only=True))
    rw = a.build_argv(task(tmp_path))
    assert ro[:2] == ["claude", "-p"]
    assert _value(ro, "--model") == "sonnet" and _value(ro, "--output-format") == "json"
    assert _value(ro, "--tools") == _value(ro, "--allowedTools") == "Read,Grep,Glob"
    assert set(_value(rw, "--tools").split(",")) == {"Read", "Grep", "Glob", "Edit", "Write"}
    for argv in (ro, rw):
        allowed = _value(argv, "--tools").split(",") + _value(argv, "--allowedTools").split(",")
        assert not {"Bash", "WebFetch", "WebSearch"} & set(allowed)
        assert {"Bash", "WebFetch", "WebSearch"} <= set(_value(argv, "--disallowedTools").split(","))
        assert _value(argv, "--permission-mode") == "dontAsk"
        assert "--no-session-persistence" in argv and "--strict-mcp-config" in argv
        assert not any(a.startswith("--max-turns") for a in argv)  # unsupported => never guessed
        assert "do it" not in argv  # prompt goes via stdin
    assert {"Edit", "Write"} <= set(_value(ro, "--disallowedTools").split(","))


def test_max_turns_passed_only_when_documented(tmp_path):
    a = adapter(FakeRunner(help_text=HELP_2_1_345 + "  --max-turns <n>   Maximum turns\n"))
    assert "--max-turns=5" in a.build_argv(task(tmp_path, max_turns=5))


def test_model_is_required(tmp_path):
    a = adapter(FakeRunner(), model=None)
    with pytest.raises(AdapterError):
        a.build_argv(task(tmp_path, model=None))
    r = a.run(task(tmp_path, model=None))
    assert not r.ok and "model" in r.error


def test_prompt_contains_allowed_paths_as_instructions(tmp_path):
    p = ClaudeCodeAdapter.compose_prompt(task(tmp_path, allowed_paths=["devtools/adapter.py"]))
    assert "devtools/adapter.py" in p and "do it" in p
    assert "READ-ONLY" in ClaudeCodeAdapter.compose_prompt(task(tmp_path, read_only=True))


# ---- run -------------------------------------------------------------------------------------------

def test_run_scrubs_environment_and_uses_cwd(tmp_path):
    r = FakeRunner()
    res = adapter(r).run(task(tmp_path))
    assert res.ok, res.error
    (argv, kw), = r.session_calls()
    env = kw["env"]
    assert "OPENAI_API_KEY" not in env and "ANTHROPIC_API_KEY" not in env
    assert "GITHUB_TOKEN" not in env and "MY_SECRET_VALUE" not in env
    assert env["PATH"] == "/usr/bin" and env["HOME"] == "/home/u"
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "oauth-sub"
    assert env["LLM_PROVIDER"] == "mock" and env["ALLOW_PAID_API"] == "false"
    assert kw["cwd"] == str(tmp_path) and kw["timeout"] == 1800 and "do it" in kw["input"]
    for _, call_kw in r.calls:
        assert "OPENAI_API_KEY" not in call_kw["env"]


def test_run_parses_recorded_json_payload(tmp_path):
    res = adapter(FakeRunner()).run(task(tmp_path))
    assert res.ok and res.output_text.startswith("Done.")
    assert res.structured == {"changed": ["devtools/x.py"]}
    assert res.usage["input_tokens"] == 1200 and res.usage["output_tokens"] == 340
    assert res.usage["num_turns"] == 3 and res.usage["duration_ms"] == 4321
    assert res.usage["max_turns_enforced"] is False
    assert res.cost_usd == 0.0 and not res.interrupted


def test_verify_is_cached(tmp_path):
    r = FakeRunner()
    a = adapter(r)
    a.run(task(tmp_path))
    a.run(task(tmp_path))
    assert sum(1 for c in r.calls if c[0][1:] == ["--help"]) == 1


def test_timeout_maps_to_interrupted(tmp_path):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"], output="partial")

    res = adapter(FakeRunner(session=slow)).run(task(tmp_path, timeout_s=5))
    assert res.interrupted and not res.ok and "timeout" in res.error


def test_keyboard_interrupt_maps_to_interrupted(tmp_path):
    def interrupted(argv, **kw):
        raise KeyboardInterrupt

    res = adapter(FakeRunner(session=interrupted)).run(task(tmp_path))
    assert res.interrupted and not res.ok


def test_is_error_means_not_ok(tmp_path):
    payload = dict(RESULT_PAYLOAD, is_error=True, subtype="error_max_turns")
    res = adapter(FakeRunner(session=payload)).run(task(tmp_path))
    assert not res.ok and "error" in res.error


def test_cost_with_allow_paid_false_is_not_ok(tmp_path):
    payload = dict(RESULT_PAYLOAD, total_cost_usd=0.042)
    res = adapter(FakeRunner(session=payload)).run(task(tmp_path))
    assert not res.ok and "cost" in res.error and res.cost_usd == pytest.approx(0.042)
    missing = {k: v for k, v in RESULT_PAYLOAD.items() if k != "total_cost_usd"}
    assert not adapter(FakeRunner(session=missing)).run(task(tmp_path)).ok
    paid = adapter(FakeRunner(help_text=HELP_WITH_BUDGET, session=payload), allow_paid=True,
                   max_budget_usd=1.0).run(task(tmp_path))
    assert paid.ok and paid.cost_usd == pytest.approx(0.042)
    # a paid run without a budget cap is refused before any session starts
    r = FakeRunner(help_text=HELP_WITH_BUDGET, session=payload)
    unbounded = adapter(r, allow_paid=True).run(task(tmp_path))
    assert not unbounded.ok and "max_budget_usd" in unbounded.error and r.session_calls() == []


def test_model_not_allowed_refuses_before_starting(tmp_path):
    r = FakeRunner()
    res = adapter(r, allowed_models=()).run(task(tmp_path))
    assert not res.ok and "not explicitly allowed" in res.error
    assert r.session_calls() == []


def test_paid_key_only_passed_with_allow_paid(tmp_path):
    r = FakeRunner(help_text=HELP_WITH_BUDGET)
    adapter(r, allow_paid=True, max_budget_usd=1.0).run(task(tmp_path))
    env = r.session_calls()[0][1]["env"]
    assert env["ANTHROPIC_API_KEY"] == "sk-ant-should-not-leak" and "OPENAI_API_KEY" not in env


def test_garbage_output_is_not_ok(tmp_path):
    res = adapter(FakeRunner(session=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "boom", "err"))).run(
        task(tmp_path))
    assert not res.ok and "no JSON result" in res.error


def test_helpers():
    assert extract_json_object('x ```json\n{"a": 1}\n``` y') == {"a": 1}
    assert extract_json_object('prefix {"b": [1]} suffix') == {"b": [1]}
    assert extract_json_object("nothing") is None
    env = scrubbed_env({"PATH": "p", "OPENAI_API_KEY": "k", "AWS_SECRET_ACCESS_KEY": "s"})
    assert env == {"PATH": "p", "LLM_PROVIDER": "mock", "ALLOW_PAID_API": "false", "PYTHONDONTWRITEBYTECODE": "1",
                   "PYTEST_ADDOPTS": "-p no:cacheprovider"}


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("claude") is None, reason="Claude Code not installed")
def test_real_claude_version_and_help_only():
    """Calls only `claude --version` and `claude --help`; never starts a session."""
    info = ClaudeCodeAdapter(model="sonnet").verify()
    assert info["headless"] and Path(shutil.which("claude")).name == "claude"
