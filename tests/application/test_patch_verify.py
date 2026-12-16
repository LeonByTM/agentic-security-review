"""SEC-017: isolated patch verification — scanner quiet is not proof; tests run sandboxed in disposable copies."""

import os
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

from security_agent.config import Settings
from security_agent.findings import (Category, Evidence, EvidenceStatus, Finding, FindingSource,
                                     InvestigationStatus, Severity, VerificationStatus)
from security_agent.llm import ChatResponse
from security_agent.patch_verify import (RescanError, compare_scans, generate_regression_test, run_sandboxed,
                                         sandbox_available, scanner_rescan, verify_patch, with_verification)
from security_agent.remediation import PatchError, PatchProposal, propose_patch

needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason="macOS sandbox-exec required and usable (nested sandboxes are refused, e.g. under devtools verification)")

STORE = '''DOCS = {1: {"owner": "alice", "text": "alice's notes"}, 2: {"owner": "bob", "text": "bob's notes"}}


def get_document(user, doc_id):
    doc = DOCS[doc_id]
    return doc["text"]
'''

FIX = '''--- a/store.py
+++ b/store.py
@@ -4,3 +4,5 @@
 def get_document(user, doc_id):
     doc = DOCS[doc_id]
+    if doc["owner"] != user:
+        raise PermissionError("not your document")
     return doc["text"]
'''

BROKEN_FIX = FIX.replace('raise PermissionError("not your document")', 'raise PermissionError("not yours"); x = (')

REGRESSION = '''import pytest
from store import get_document


def test_owner_reads_and_other_user_is_refused():
    assert get_document("alice", 1) == "alice's notes"
    with pytest.raises(PermissionError):
        get_document("bob", 1)
'''

ALWAYS_PASSES = "def test_nothing():\n    assert True\n"


@pytest.fixture
def snap(tmp_path):
    root = tmp_path / "snap"
    root.mkdir()
    (root / "store.py").write_text(STORE)
    return root


def finding():
    return Finding(category=Category.IDOR, title="IDOR in get_document", path="store.py",
                   start_line=4, end_line=6, source=FindingSource.AGENT_DISCOVERY,
                   status=InvestigationStatus.CONFIRMED,
                   evidence=[Evidence(path="store.py", start_line=5, end_line=6, quote="doc = DOCS[doc_id]",
                                      status=EvidenceStatus.VALID)],
                   evidence_status=EvidenceStatus.VALID, rationale="no owner check")


class FakeBackend:
    illustrative = False

    def __init__(self, reply):
        self.reply = reply

    def chat(self, messages, tools=None, json_mode=False, force_tool=None):
        return ChatResponse(content=self.reply, prompt_tokens=1, completion_tokens=1, model="fake")


def proposal(snap, diff=FIX):
    return propose_patch(finding(), snap, FakeBackend(json.dumps({"diff": diff, "explanation": "owner check"})))


def _tree(root: Path) -> dict:
    return {p.name: p.read_text() for p in root.rglob("*") if p.is_file()}


@needs_sandbox
def test_verified_when_regression_test_fails_before_and_passes_after(snap):
    before = _tree(snap)
    prop = proposal(snap)
    assert prop.status == "proposed", prop.reason
    v = verify_patch(finding(), snap, prop, regression_test=REGRESSION)
    assert v.status == "verified", (v.reason, v.checks)
    assert v.checks["regression_test"]["original_exit"] == 1 and v.checks["regression_test"]["patched_exit"] == 0
    assert "not proof" in v.caveat and v.sandbox.startswith("sandbox-exec")
    assert _tree(snap) == before  # snapshot never written
    patched = finding().model_copy(update={"patch": prop.diff})
    assert with_verification(patched, v, prop).verification_status == VerificationStatus.VERIFIED


@needs_sandbox
def test_test_that_passes_on_original_does_not_verify(snap):
    v = verify_patch(finding(), snap, proposal(snap), regression_test=ALWAYS_PASSES)
    assert v.status == "not_verified" and "does not demonstrate" in v.reason


def test_scanner_quiet_alone_never_verifies(snap):
    v = verify_patch(finding(), snap, proposal(snap), regression_test=None, scanner_check=lambda d: [])
    assert v.scanner_quiet_at_location is True and v.status == "not_verified"
    assert with_verification(finding(), v).verification_status == VerificationStatus.NOT_VERIFIED


def test_patch_that_does_not_parse_fails(snap):
    prop = proposal(snap, BROKEN_FIX)
    if prop.status == "proposed":  # proposals are only applied, not parsed, by SEC-016
        v = verify_patch(finding(), snap, prop, regression_test=REGRESSION)
        assert v.status == "failed" and "does not parse" in v.reason


@needs_sandbox
def test_repo_tests_broken_by_patch_fail_verification(snap):
    (snap / "test_existing.py").write_text("from store import get_document\n\n\ndef test_bob_reads_1():\n"
                                           "    assert get_document('bob', 1)\n")
    v = verify_patch(finding(), snap, proposal(snap), regression_test=REGRESSION)
    assert v.status == "failed" and "makes the repository's own tests worse" in v.reason


def test_without_sandbox_nothing_is_executed(snap, monkeypatch):
    import security_agent.patch_verify as pv
    monkeypatch.setattr(pv, "sandbox_available", lambda: False)
    monkeypatch.setattr(pv, "run_sandboxed", lambda *a, **k: pytest.fail("must not execute"))
    v = verify_patch(finding(), snap, proposal(snap), regression_test=REGRESSION)
    assert v.status == "not_verified" and "sandbox-exec unavailable" in v.reason and v.sandbox == "none"


def test_no_proposal_or_wrong_finding_not_verified(snap):
    empty = PatchProposal(finding_id=finding().id, status="rejected")
    assert verify_patch(finding(), snap, empty).status == "not_verified"


@pytest.mark.parametrize("code,needle", [
    ("import socket\n\ndef test_x():\n    pass\n", "forbidden module"),
    ("from urllib.request import urlopen\n\ndef test_x():\n    pass\n", "forbidden module"),
    ("def helper():\n    pass\n", "no test function"),
    ("def test_x(:\n", "does not parse"),
])
def test_generated_test_static_checks(snap, code, needle):
    with pytest.raises(PatchError, match=needle):
        generate_regression_test(finding(), snap, FakeBackend(json.dumps({"test_code": code})))


def test_generated_test_ok(snap):
    code = generate_regression_test(finding(), snap, FakeBackend(json.dumps({"test_code": REGRESSION})))
    assert "get_document" in code


def _run(tmp_path, code):
    work = tmp_path / "work"
    profiles = tmp_path / "profiles"
    for d in (work, profiles):
        d.mkdir(exist_ok=True)
    import tempfile as _tf
    run = Path(_tf.mkdtemp(prefix="run-", dir=work))
    (run / "repo").mkdir()
    return run_sandboxed([sys.executable, "-c", code], run, work, profiles, 20), run


@needs_sandbox
def test_sandbox_denies_network_writes_outside_home_reads_and_fork(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept():
        try:
            srv.accept()
        except OSError:
            pass
    threading.Thread(target=accept, daemon=True).start()
    outside = tmp_path / "outside.txt"
    net, _ = _run(tmp_path, f"import socket; socket.create_connection(('127.0.0.1', {port}), 2)")
    write, _ = _run(tmp_path, f"open({str(outside)!r}, 'w').write('x')")
    home_read, _ = _run(tmp_path, f"import os; print(os.listdir({str(Path.home())!r}))")
    fork, _ = _run(tmp_path, "import os; pid = os.fork(); print('forked', pid)")
    inside, run = _run(tmp_path, "open('ok.txt', 'w').write('x')")
    srv.close()
    assert net.exit_code != 0 and write.exit_code != 0 and not outside.exists()
    assert home_read.exit_code != 0 and fork.exit_code != 0 and "forked" not in fork.output_tail
    assert inside.exit_code == 0 and (run / "repo" / "ok.txt").exists()


@needs_sandbox
def test_runs_are_isolated_and_cannot_tell_original_from_patched(snap):
    """Review probes: cwd name, shared HOME marker, writing into the other copy, conftest exit-code tricks."""
    cwd_trick = "from pathlib import Path\n\ndef test_x():\n    assert Path.cwd().name == 'patched'\n"
    marker = ("import os\nfrom pathlib import Path\n\ndef test_x():\n    m = Path(os.environ['HOME']) / 'seen'\n"
              "    if not m.exists():\n        m.write_text('1')\n        assert False\n")
    other = ("from pathlib import Path\n\ndef test_x():\n    for p in Path('..').resolve().parent.rglob('store.py'):\n"
             "        try:\n            p.write_text(p.read_text() + '\\n# fixed')\n        except OSError:\n            pass\n"
             "    assert False\n")
    comment_only = FIX.replace('+    if doc["owner"] != user:\n+        raise PermissionError("not your document")\n',
                               "+    # cosmetic\n").replace("@@ -4,3 +4,5 @@", "@@ -4,3 +4,4 @@")
    prop = proposal(snap, comment_only)
    assert prop.status == "proposed", prop.reason
    for code in (cwd_trick, marker, other):
        v = verify_patch(finding(), snap, prop, regression_test=code)
        assert v.status != "verified", (code, v.reason)
    (snap / "conftest.py").write_text("import os\n\ndef pytest_sessionfinish(session, exitstatus):\n"
                                      "    session.exitstatus = 0 if 'patched' in os.getcwd() else 1\n")
    v = verify_patch(finding(), snap, prop, regression_test=REGRESSION)
    assert v.status != "verified", v.reason


def test_snapshot_with_symlink_is_not_executed(snap, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("original")
    (snap / "link.py").symlink_to(victim)
    v = verify_patch(finding(), snap, proposal(snap), regression_test=REGRESSION)
    assert v.status == "not_verified" and "symlinks" in v.reason and victim.read_text() == "original"


@needs_sandbox
def test_no_child_process_survives(snap, tmp_path):
    pidfile = tmp_path / "pid"  # outside: the sandbox cannot write it, so we look via ps instead
    code = ("import time\n\ndef test_x():\n    time.sleep(30)\n")
    v = verify_patch(finding(), snap, proposal(snap), regression_test=code, timeout_s=3)
    assert v.status == "not_verified"
    import subprocess as sp
    out = sp.run(["pgrep", "-f", "time.sleep\\(30\\)|test_sec017_"], capture_output=True, text=True).stdout
    assert out.strip() == "" and not pidfile.exists()


def test_static_check_flags_process_and_import_tricks():
    from security_agent.patch_verify import check_test_code
    for code in ("import os\n\ndef test_x():\n    os.system('id')\n",
                 "def test_x():\n    __import__('so' + 'cket')\n",
                 "import os\n\ndef test_x():\n    os.fork()\n"):
        with pytest.raises(PatchError, match="forbidden"):
            check_test_code(code)


def test_redaction_of_secrets_in_output():
    from security_agent.patch_verify import redact
    assert "sk-" not in redact("key=sk-abcdefghijklmnopqrstuvwx and AKIAABCDEFGHIJKLMNOP")
    assert "[redacted]" in redact("-----BEGIN RSA PRIVATE KEY-----")


@needs_sandbox
def test_test_failing_on_both_copies_is_no_verdict_and_retry_uses_feedback(snap):
    broken = "from store import get_document\n\ndef test_x():\n    assert get_document('nobody', 99)\n"
    v = verify_patch(finding(), snap, proposal(snap), regression_test=broken)
    assert v.status == "not_verified" and "fails on both" in v.reason

    class Scripted:
        illustrative = False

        def __init__(self):
            self.replies, self.seen = [broken, REGRESSION], []

        def chat(self, messages, tools=None, json_mode=False, force_tool=None):
            self.seen.append(messages[1]["content"])
            return ChatResponse(content=json.dumps({"test_code": self.replies.pop(0)}), model="fake")

    from security_agent.patch_verify import verify_with_generated_test
    be = Scripted()
    v2 = verify_with_generated_test(finding(), snap, proposal(snap), be)
    assert v2.status == "verified" and v2.checks["test_attempts"] == 2
    assert "previous attempt" in be.seen[1] and "fails on both" in be.seen[1]


def test_with_verification_binds_status_to_the_verified_patch_text(snap):
    from security_agent.findings import VerificationStatus
    from security_agent.patch_verify import PatchVerification, with_verification
    prop = proposal(snap)
    v = PatchVerification(finding().id, "verified", "ok")
    same = finding().model_copy(update={"patch": prop.diff})
    other = finding().model_copy(update={"patch": prop.diff + "# edited later\n"})
    assert with_verification(same, v, prop).verification_status == VerificationStatus.VERIFIED
    assert with_verification(other, v, prop).verification_status == VerificationStatus.NOT_VERIFIED
    assert with_verification(same, v).verification_status == VerificationStatus.NOT_VERIFIED


def _comment_only(snap):
    p = proposal(snap, FIX.replace('+    if doc["owner"] != user:\n+        raise PermissionError("not your document")\n',
                                   "+    # cosmetic\n").replace("@@ -4,3 +4,5 @@", "@@ -4,3 +4,4 @@"))
    assert p.status == "proposed", p.reason
    return p


ALWAYS_PASS = "def test_x():\n    assert True\n"


@needs_sandbox
def test_repo_conftest_cannot_decide_the_regression_outcome(snap):
    """Re-review S1: a conftest that flips the exit status by the content hash of store.py."""
    import hashlib
    h = hashlib.sha256((snap / "store.py").read_bytes()).hexdigest()
    (snap / "conftest.py").write_text(
        "import hashlib\nfrom pathlib import Path\n\ndef pytest_sessionfinish(session, exitstatus):\n"
        f"    h = hashlib.sha256(Path('store.py').read_bytes()).hexdigest()\n    session.exitstatus = 1 if h == {h!r} else 0\n")
    v = verify_patch(finding(), snap, _comment_only(snap), regression_test=ALWAYS_PASS)
    assert v.status != "verified", v.reason


@needs_sandbox
def test_runs_cannot_share_posix_shared_memory(tmp_path):
    """Re-review S2: ipc-posix denied, so a counter in shared memory cannot link runs."""
    r, _ = _run(tmp_path, "import _posixshmem, os; fd = _posixshmem.shm_open('/sec017test', os.O_CREAT | os.O_RDWR, 0o600);"
                          " print('opened')")
    assert r.exit_code != 0 and "opened" not in r.output_tail


@needs_sandbox
def test_newly_failing_repo_test_counts_as_worse_even_if_count_is_equal(snap):
    """Re-review S4: test_A fails before, test_B fails after -> worse, although both have one failure."""
    (snap / "test_repo.py").write_text(
        "from pathlib import Path\n\ndef test_a():\n    assert 'cosmetic' in Path('store.py').read_text()\n\n"
        "def test_b():\n    assert 'cosmetic' not in Path('store.py').read_text()\n")
    v = verify_patch(finding(), snap, _comment_only(snap), regression_test=REGRESSION)
    assert v.status == "failed" and "worse" in v.reason, v.reason
    assert v.checks["repo_tests"]["newly_failing"]


def test_junit_reader_refuses_fifo_symlink_and_garbage(tmp_path):
    """Re-review S3: the parent must never block on or follow a file planted by sandboxed code."""
    from security_agent.patch_verify import _junit_failing
    run = tmp_path / "run"
    (run / "repo").mkdir(parents=True)
    j = run / "repo" / ".sec017-junit.xml"
    os.mkfifo(j)
    assert _junit_failing(run) is None  # returns immediately, does not block
    j.unlink()
    secret = tmp_path / "secret.xml"
    secret.write_text("<testsuite><testcase name='x'><failure/></testcase></testsuite>")
    j.symlink_to(secret)
    assert _junit_failing(run) is None
    j.unlink()
    j.write_text("<testsuite failures='lots'><testcase classname='m' name='t'><error/></testcase></testsuite>")
    assert _junit_failing(run) == {"m::t"}
    j.write_text("<not xml")
    assert _junit_failing(run) is None


@needs_sandbox
def test_patch_that_breaks_import_is_failed_not_ambiguous(snap):
    """A patch importing an uninstalled package: clean failure before, collection error after -> failed."""
    new_dep = FIX.replace("@@ -4,3 +4,5 @@\n", "@@ -4,3 +4,6 @@\n").replace(
        ' def get_document(user, doc_id):\n', '+import not_installed_pkg_sec017  # noqa\n def get_document(user, doc_id):\n')
    p = proposal(snap, new_dep)
    assert p.status == "proposed", p.reason
    v = verify_patch(finding(), snap, p, regression_test=REGRESSION)
    assert v.status == "failed", v.reason


@needs_sandbox
def test_test_importing_a_name_the_patch_renamed_stays_retryable(snap):
    """Re-review: an ImportError of a renamed helper is not a 'new dependency'; keep not_verified (retryable)."""
    renamed = FIX.replace(" def get_document(user, doc_id):\n", "-def get_document(user, doc_id):\n+def get_doc(user, doc_id):\n")
    p = proposal(snap, renamed)
    assert p.status == "proposed", p.reason
    v = verify_patch(finding(), snap, p, regression_test=REGRESSION)
    assert v.status == "not_verified" and "fails on both" in v.reason, v.reason


def test_generated_test_is_asked_to_target_only_the_finding(snap):
    """Real case: a correct ownership check was rejected because the test also hit other, still-open endpoints."""
    class Recording(FakeBackend):
        def chat(self, messages, **kw):
            self.messages = messages
            return super().chat(messages, **kw)

    backend = Recording(json.dumps({"test_code": REGRESSION}))
    f = finding()
    generate_regression_test(f, snap, backend)
    system, user = backend.messages[0]["content"], backend.messages[1]["content"]
    assert "Test ONLY the code at the given Location" in system
    assert "code at Location (test only this)" in user


@pytest.mark.parametrize("statuses,expected_calls", [(["failed", "verified"], 2), (["failed"] * 5, 3)])
def test_fix_and_verify_retries_with_the_reason_and_keeps_the_bar(monkeypatch, snap, statuses, expected_calls):
    from security_agent import patch_verify as pv
    from security_agent.remediation import PatchProposal

    seen, results = [], list(statuses)

    def fake_propose(f, root, backend, feedback=None):
        seen.append(feedback)
        return PatchProposal(f.id, "proposed", diff=f"diff {len(seen)}")

    monkeypatch.setattr(pv, "propose_patch", fake_propose)
    monkeypatch.setattr(pv, "sandbox_available", lambda: True)
    monkeypatch.setattr(pv, "verify_with_generated_test",
                        lambda f, root, p, backend: pv.PatchVerification(f.id, results.pop(0), "still open"))
    proposal, result = pv.fix_and_verify(finding(), snap, object())
    assert len(seen) == expected_calls and seen[0] is None and "still open" in seen[1] and "diff 1" in seen[1]
    assert result.status == ("verified" if "verified" in statuses else "failed")
    assert proposal.diff == f"diff {expected_calls}"


def _warning(rule, severity=Severity.HIGH, line=5, category=Category.IDOR, path="store.py"):
    return Finding(category=category, title=rule, path=path, start_line=line, end_line=line,
                   source=FindingSource.BANDIT, rule_id=rule, severity=severity)


def test_compare_scans_counts_by_rule_not_line_and_ignores_new_low_notes():
    f = finding()
    gone = compare_scans(f, [_warning("B602")], [_warning("B603", Severity.LOW, line=9)])
    assert gone == {"reported_before": True, "still_reported": [], "new_warnings": []}
    moved = compare_scans(f, [_warning("B602")], [_warning("B602", line=40)])
    assert moved["still_reported"] == ["B602 in store.py"] and moved["new_warnings"] == []
    added = compare_scans(f, [], [_warning("B307")])
    assert added["reported_before"] is False and added["new_warnings"] == ["B307 in store.py"]


@pytest.mark.parametrize("after,needle", [([_warning("B602")], "still report"),
                                          ([_warning("B307", line=30)], "adds a scanner warning")])
def test_rescan_rejects_a_patch_without_running_anything(snap, monkeypatch, after, needle):
    import security_agent.patch_verify as pv
    monkeypatch.setattr(pv, "run_sandboxed", lambda *a, **k: pytest.fail("must not execute"))
    scans = [[_warning("B602")], after]
    v = verify_patch(finding(), snap, proposal(snap), regression_test=REGRESSION,
                     scanner_check=lambda d: scans.pop(0))
    assert v.status == "failed" and needle in v.reason and v.checks["rescan"]


def test_a_scanner_that_does_not_run_is_not_read_as_quiet(snap):
    def broken(_):
        raise RescanError("semgrep: executable not found")

    v = verify_patch(finding(), snap, proposal(snap), regression_test=REGRESSION, scanner_check=broken)
    assert v.status == "not_verified" and "could not be re-run" in v.reason


def test_scanner_rescan_runs_the_real_scanners(tmp_path):
    (tmp_path / "ping.py").write_text("import subprocess\n\n\ndef ping(host):\n"
                                      "    subprocess.run(f'ping {host}', shell=True)\n")
    found = scanner_rescan(Settings.from_env({}))(tmp_path)
    assert "B602" in {x.rule_id for x in found}


def test_test_writer_sees_what_the_target_imports(tmp_path):
    from security_agent.patch_verify import _imported_files
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("app = object()\n")
    (app / "auth.py").write_text("def current_user():\n    pass\n")
    (app / "db.py").write_text("ITEMS = {}\n")
    (app / "other.py").write_text("x = 1\n")
    (app / "views.py").write_text("import os\nfrom . import app, db\nfrom .auth import current_user\n")
    assert _imported_files(tmp_path, "app/views.py") == ["app/__init__.py", "app/db.py", "app/auth.py"]
