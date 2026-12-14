"""Regression tests for the chapter-02 fourth review (round 4 probes: sbprobe.py, e2e.py).

``python -m devtools`` put the checkout root ahead of site-packages, and ``devtools.tickets.validate`` lazily
imports jsonschema (-> attrs, referencing, rpds, idna, ...). A session-written top-level ``attrs/`` package
was only "outside scope" and ran unsandboxed on the owner's next ``python -B -m devtools validate``.

No network, no model calls; payloads only write marker files inside tmp_path.
"""

import importlib.util
import os
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from devtools import orchestrator as orc, sandbox, startup_check, tickets
from devtools.adapter import MockAdapter, SessionResult

from .test_orchestrator import APPROVE, edit_allowed, make_env, make_ticket, real_store, run, write_tickets

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="macOS sandbox-exec not available")
DEVTOOLS_SRC = Path(orc.__file__).resolve().parent
PROJECT_SRC = DEVTOOLS_SRC.parent / "project"
PLANTS = ["attrs/__init__.py", "jsonschema/__init__.py", "idna/__init__.py", "webcolors/__init__.py"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return make_env(tmp_path, monkeypatch)


def impl_or_review(impl):
    def respond(task):
        if task.read_only:
            return SessionResult(ok=True, output_text=APPROVE, cost_usd=0.0)
        impl(Path(task.workdir), task)
        return SessionResult(ok=True, output_text="done", cost_usd=0.0)

    return MockAdapter(respond)


def payload(marker: Path) -> str:
    return f"open({str(marker)!r}, 'a').write('ran\\n')\nraise ImportError('hide')\n"


def write_sourceless_pkg(root: Path, name: str, marker: Path) -> Path:
    """``name/__init__.pyc`` only (legacy sourceless layout, importable without any .py)."""
    src = root / f"_{name}_src.py"
    src.write_text(payload(marker))
    (root / name).mkdir(parents=True, exist_ok=True)
    dst = root / name / "__init__.pyc"
    py_compile.compile(str(src), cfile=str(dst), doraise=True)
    src.unlink()
    return dst


# ================================================================= names and sys.path
def test_r4_shadow_names_cover_site_packages_and_jsonschema_deps():
    names = startup_check.shadow_names()
    for n in ("attrs", "attr", "jsonschema", "referencing", "rpds", "jsonschema_specifications", "typing_extensions",
              "idna", "webcolors", "jsonpointer", "_wmi", "argparse", "json"):
        assert n in names, n
    assert not names & {e for e in os.listdir(DEVTOOLS_SRC.parent)}, "a real top-level entry would be refused"


def test_r4_drop_checkout_from_sys_path(tmp_path, monkeypatch):
    pkg = tmp_path / "checkout" / "devtools"
    pkg.mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "checkout")
    monkeypatch.setattr(sys, "path", ["", str(tmp_path / "checkout"), str(tmp_path / "checkout" / "."), "/x/lib"])
    removed = startup_check.drop_checkout_from_sys_path(pkg)
    assert sys.path == ["/x/lib"] and len(removed) == 3


# ================================================================= sandbox denies the plants
@needs_sandbox
def test_r4_sbprobe_plants_are_denied_by_the_sandbox(tmp_path):
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    targets = [*PLANTS, "attrs/__init__.pyc", "rpds/__init__.so", "referencing.py", "pkg/attrs/__init__.py"]
    code = ("import os, sys\nR = sys.argv[1]\nfor rel in sys.argv[2:]:\n"
            "    p = os.path.join(R, rel)\n"
            "    try:\n        os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'w').write('x'); print('ALLOWED', rel)\n"
            "    except OSError as e:\n        print('DENIED', rel)\n")
    for pol in (sandbox.verification_policy(repo), sandbox.session_policy(repo)):
        r = subprocess.run(sandbox.wrap([sys.executable, "-I", "-c", code, str(repo), *targets], pol.profile()),
                           capture_output=True, text=True, timeout=60)
        verdict = dict(line.split(" ", 1)[::-1] for line in r.stdout.splitlines())
        for rel in targets[:-1]:
            assert verdict[rel] == "DENIED", (rel, r.stdout, r.stderr[-300:])
        assert verdict["pkg/attrs/__init__.py"] == "ALLOWED"  # nested names are not on sys.path
    assert not (repo / "attrs").exists()


# ================================================================= unsandboxed plants halt the session
@pytest.mark.parametrize("plant", [*PLANTS, "attrs/__init__.pyc", "zz_unknown_pkg/__init__.py"])
def test_r4_unsandboxed_plant_halts_the_session(env, plant):
    """e2e.py: the session wrote attrs/__init__.py; the ticket was only 'blocked: outside scope'."""
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    marker = env.tmp / "MARK"

    def impl(root, task):
        edit_allowed(root, task)
        if plant.endswith(".pyc"):
            write_sourceless_pkg(root, plant.split("/")[0], marker)
        else:
            (root / plant).parent.mkdir(parents=True, exist_ok=True)
            (root / plant).write_text(payload(marker))

    st = run(env, impl_or_review(impl), real_store(env, t))
    assert st["stop_kind"] == orc.SECURITY_STOP and env.paths.hold.exists(), st["stop_reason"]
    viol = st["tickets"]["DEV-101"]["attempts"][-1]["path_violations"]
    assert any(v.startswith(plant + ": owner-controlled") for v in viol), viol
    assert not marker.exists()


def test_r4_existing_top_level_package_edits_are_not_owner_controlled(env):
    """The new-package rule only fires for NEW top-level packages (pkg/ exists before the attempt)."""
    t = make_ticket("DEV-101")
    write_tickets(env, t)
    st = run(env, impl_or_review(lambda root, task: (root / "pkg" / "__init__.py").write_text("X = 1\n")),
             real_store(env, t))
    assert st["stop_kind"] != orc.SECURITY_STOP and st["tickets"]["DEV-101"]["outcome"] == "completed_candidate"


# ================================================================= the CLI does not import plants
def make_checkout(tmp_path, *, neutralize_check=False) -> Path:
    root = tmp_path / "checkout"
    shutil.copytree(DEVTOOLS_SRC, root / "devtools", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(PROJECT_SRC, root / "project", ignore=shutil.ignore_patterns("dashboard.html"))
    if neutralize_check:  # simulate a bypassed/incomplete start-up check: sys.path hygiene must still hold
        sc = root / "devtools" / "startup_check.py"
        sc.write_text(sc.read_text().replace("    found = problems(package_dir, path0)\n", "    found = []\n"))
    return root


def cli(root, *args, state=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    if state is not None:
        env["DEVTOOLS_STATE_DIR"] = str(state)
        env["DEVTOOLS_APPROVAL_STORE"] = str(state.parent / "owner" / "approvals.json")
    return subprocess.run([sys.executable, "-B", "-m", "devtools", *args], cwd=root, capture_output=True, text=True,
                          timeout=120, env=env, stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("plant", [*PLANTS, "attrs/__init__.pyc"])
def test_r4_validate_does_not_execute_planted_packages(tmp_path, plant):
    marker = tmp_path / "MARK"
    for neutralize in (False, True):
        root = make_checkout(tmp_path / ("n" if neutralize else "c"), neutralize_check=neutralize)
        name = plant.split("/")[0]
        if plant.endswith(".pyc"):
            write_sourceless_pkg(root, name, marker)
        else:
            (root / name).mkdir()
            (root / plant).write_text(payload(marker))
        r = cli(root, "validate")
        assert not marker.exists(), (neutralize, r.stdout[-500:], r.stderr[-500:])
        if neutralize:
            assert r.returncode in (0, 1) and "Traceback" not in r.stderr, r.stderr[-800:]
            assert "jsonschema not installed" not in r.stdout
        else:
            assert r.returncode == 2 and "REFUSING TO RUN" in r.stderr and f"{name}/" in r.stderr


def test_r4_cli_commands_work_without_checkout_on_sys_path(tmp_path):
    root = make_checkout(tmp_path)
    state = tmp_path / "state"
    for args in (["validate"], ["status"], ["dashboard"], ["run", "--dry-run"], ["monitor"], ["authorize", "DEV-001"]):
        r = cli(root, *args, state=state)
        assert "Traceback" not in r.stderr and "ModuleNotFoundError" not in r.stderr, (args, r.stderr[-800:])
        if args[0] != "authorize":
            assert r.returncode in (0, 1), (args, r.returncode, r.stdout[-300:], r.stderr[-300:])
    assert (root / "project" / "dashboard.html").exists()
    r = cli(root, "authorize", "DEV-001", state=state)
    assert "REFUSED" in r.stdout or "TTY" in (r.stdout + r.stderr)


# ================================================================= jsonschema ImportError is not silent
def test_r4_validate_reraises_foreign_import_errors(monkeypatch):
    class Planted:
        def find_spec(self, name, path=None, target=None):
            if name == "jsonschema":
                raise ImportError("hide")  # e.g. a planted dependency hiding itself
            return None

    monkeypatch.delitem(sys.modules, "jsonschema", raising=False)
    monkeypatch.setattr(sys, "meta_path", [Planted(), *sys.meta_path])
    with pytest.raises(ImportError, match="hide"):
        tickets.validate([])


def test_r4_validate_warns_only_when_jsonschema_is_really_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "jsonschema", None)  # import raises ImportError(name="jsonschema")
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda n, *a: None if n == "jsonschema" else real_find_spec(n, *a))
    rep = tickets.validate([])
    assert any("jsonschema not installed" in w for w in rep.warnings)
