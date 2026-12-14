"""pip-audit dependency check (security_agent.deps) and the fast pre-commit check (security_agent.precommit)."""

import json
import subprocess

import pytest

from security_agent import deps, precommit


def test_split_pins_keeps_only_exact_pins():
    pinned, other = deps.split_pins("flask==3.1.3\nrequests>=2\n# c\n-r other.txt\nPyYAML[extra]==6.0  # x\n"
                                    "git+https://x/y\nfoo==1.0; python_version<'3.8'\n")
    assert pinned == ["flask==3.1.3", "PyYAML[extra]==6.0"]
    assert other == ["requests>=2", "-r other.txt", "git+https://x/y", "foo==1.0; python_version<'3.8'"]


def test_requirement_files_skip_symlinks_and_venvs(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "requirements.txt").write_text("b==1\n")
    (tmp_path / "requirements-dev.txt").symlink_to(tmp_path / "requirements.txt")
    assert deps.find_requirement_files(tmp_path) == ["requirements.txt"]


def test_audit_parses_pip_audit_json_without_installing(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\nrequests\n")
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        seen["req"] = open(cmd[cmd.index("-r") + 1]).read()
        out = {"dependencies": [{"name": "flask", "version": "2.0.0", "vulns": [
            {"id": "PYSEC-2023-62", "aliases": ["CVE-2023-30861"], "fix_versions": ["2.2.5"], "description": "d"}]}]}
        return subprocess.CompletedProcess(cmd, 1, json.dumps(out), "")

    monkeypatch.setattr(deps, "_tool_path", lambda name: "/bin/pip-audit")
    monkeypatch.setattr(deps.subprocess, "run", fake_run)
    r = deps.audit(tmp_path)
    assert "--no-deps" in seen["cmd"] and "--disable-pip" in seen["cmd"]  # nothing is installed
    assert seen["req"] == "flask==2.0.0\n"  # only exact pins are sent
    assert r.ok and r.not_checked == ["requirements.txt: requests"]
    assert [(v.package, v.vuln_id, v.fix_versions) for v in r.vulns] == [("flask", "PYSEC-2023-62", ["2.2.5"])]
    assert deps.main([str(tmp_path)]) == 1


def test_audit_reports_missing_tool(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "_tool_path", lambda name: None)
    r = deps.audit(tmp_path)
    assert not r.ok and "not found" in r.error and deps.main([str(tmp_path)]) == 2


def test_precommit_blocks_high_severity_and_ignores_other_files(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("import subprocess\n\ndef f(x):\n    subprocess.run(f'ls {x}', shell=True)\n")
    ok = tmp_path / "ok.py"
    ok.write_text("import random\n\ndef roll():\n    return random.randint(1, 6)\n")
    note = tmp_path / "notes.txt"
    note.write_text("shell=True")
    code, lines = precommit.check([str(bad)])
    if code == 2:
        pytest.skip("bandit not available")
    assert code == 1 and any(ln.startswith("BLOCK") and "B602" in ln for ln in lines)
    code2, lines2 = precommit.check([str(ok), str(note)])
    assert code2 == 0 and all(not ln.startswith("BLOCK") for ln in lines2)  # random: warning at most
    assert precommit.check([]) == (0, [])
