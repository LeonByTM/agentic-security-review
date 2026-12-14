"""SEC-016: structured patch proposals — narrow scope, isolated application, never a production change."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from security_agent.findings import (Category, EvidenceStatus, Evidence, Finding, FindingSource, InvestigationStatus)
from security_agent.llm import ChatResponse, LLMError
from security_agent.remediation import (PatchError, apply_to_isolated_copy, parse_unified_diff, propose_patch,
                                        with_patch)

SRC = '''from pathlib import Path

BASE = Path("/srv/files")


def read_doc(name):
    path = BASE / name
    return path.read_text()
'''

GOOD_DIFF = '''--- a/app/docs.py
+++ b/app/docs.py
@@ -6,3 +6,5 @@
 def read_doc(name):
-    path = BASE / name
+    path = (BASE / name).resolve()
+    if BASE.resolve() not in path.parents:
+        raise ValueError("path outside BASE")
     return path.read_text()
'''


@pytest.fixture
def snap(tmp_path):
    root = tmp_path / "snap"
    (root / "app").mkdir(parents=True)
    (root / "app" / "docs.py").write_text(SRC)
    (root / "app" / "other.py").write_text("x = 1\n")
    return root


def finding(status=InvestigationStatus.CONFIRMED, ev_status=EvidenceStatus.VALID):
    return Finding(category=Category.PATH_TRAVERSAL, title="Traversal in read_doc", path="app/docs.py",
                   start_line=7, end_line=8, source=FindingSource.AGENT_DISCOVERY, status=status,
                   evidence=[Evidence(path="app/docs.py", start_line=7, end_line=8,
                                      quote="path = BASE / name", status=ev_status)],
                   evidence_status=ev_status, rationale="name flows into the path unchecked")


class FakeBackend:
    illustrative = False

    def __init__(self, reply):
        self.reply, self.messages = reply, None

    def chat(self, messages, tools=None, json_mode=False, force_tool=None):
        self.messages = messages
        if isinstance(self.reply, Exception):
            raise self.reply
        return ChatResponse(content=self.reply, prompt_tokens=100, completion_tokens=50, model="fake")


def _reply(diff, explanation="confine the path"):
    return json.dumps({"diff": diff, "explanation": explanation})


def _tree(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()}


def test_valid_patch_is_proposed_and_snapshot_untouched(snap):
    before = _tree(snap)
    fb = FakeBackend(_reply(GOOD_DIFF))
    prop = propose_patch(finding(), snap, fb)
    assert prop.status == "proposed", prop.reason
    assert prop.changed_paths == ["app/docs.py"] and prop.allowed_paths == ["app/docs.py"]
    assert prop.applied_to_snapshot is False and _tree(snap) == before  # never a production change
    f2 = with_patch(finding(), prop)
    assert f2.patch == prop.diff and finding().patch is None
    assert "raise ValueError" in prop.diff and prop.diff.startswith("--- a/app/docs.py\n+++ b/app/docs.py\n")
    user = fb.messages[1]["content"]
    assert "<untrusted_tool_output" in user and "Editable files: app/docs.py" in user


def test_patch_touching_other_file_is_rejected(snap):
    diff = GOOD_DIFF + "--- a/app/other.py\n+++ b/app/other.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    prop = propose_patch(finding(), snap, FakeBackend(_reply(diff)))
    assert prop.status == "rejected" and "outside the finding's files" in prop.reason
    assert (snap / "app" / "other.py").read_text() == "x = 1\n"


@pytest.mark.parametrize("diff,needle", [
    ("--- /dev/null\n+++ b/app/new.py\n@@ -0,0 +1 @@\n+x\n", "creating or deleting"),
    ("--- a/app/docs.py\n+++ b/app/renamed.py\n@@ -1 +1 @@\n-a\n+b\n", "renaming"),
    ("--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n", "unsafe path"),
    ("--- a/app/docs.py\n+++ b/app/docs.py\n@@ -1,2 +1,2 @@\n a\n b\n", "changes nothing"),
    ("just some text", "unexpected line"),
    ("", "empty diff"),
])
def test_malformed_or_out_of_scope_diffs(diff, needle):
    with pytest.raises(PatchError, match=needle):
        parse_unified_diff(diff)


def test_context_mismatch_is_rejected(snap):
    bad = GOOD_DIFF.replace(" def read_doc(name):", " def read_document(name):")
    prop = propose_patch(finding(), snap, FakeBackend(_reply(bad)))
    assert prop.status == "rejected" and "does not match the snapshot" in prop.reason


def test_unconfirmed_or_unvalidated_findings_are_not_eligible(snap):
    fb = FakeBackend(_reply(GOOD_DIFF))
    assert propose_patch(finding(status=InvestigationStatus.UNCERTAIN), snap, fb).status == "not_eligible"
    assert propose_patch(finding(ev_status=EvidenceStatus.INVALID), snap, fb).status == "not_eligible"
    assert fb.messages is None  # no model call for ineligible findings


def test_model_errors_and_empty_or_garbage_replies(snap):
    assert propose_patch(finding(), snap, FakeBackend(LLMError("down"))).status == "error"
    none = propose_patch(finding(), snap, FakeBackend(_reply("", "no safe fix")))
    assert none.status == "rejected" and none.explanation == "no safe fix"
    assert propose_patch(finding(), snap, FakeBackend("not json")).status == "rejected"
    fenced = propose_patch(finding(), snap, FakeBackend("```json\n" + _reply(GOOD_DIFF) + "\n```"))
    assert fenced.status == "proposed"


def test_apply_to_isolated_copy_returns_patched_text(snap):
    out = apply_to_isolated_copy(snap, parse_unified_diff(GOOD_DIFF), ["app/docs.py"])
    assert "raise ValueError" in out["app/docs.py"] and "raise ValueError" not in (snap / "app/docs.py").read_text()


def test_mock_backend_proposals_are_illustrative(snap):
    fb = FakeBackend(_reply(GOOD_DIFF))
    fb.illustrative = True
    assert propose_patch(finding(), snap, fb).illustrative is True


def test_miscounted_hunk_header_is_recounted_but_context_must_match(snap):
    """Real gpt-4.1-mini diffs had wrong header counts/offsets (2026-12-14): placement is by exact context."""
    miscounted = GOOD_DIFF.replace("@@ -6,3 +6,5 @@", "@@ -4,2 +4,9 @@")
    prop = propose_patch(finding(), snap, FakeBackend(_reply(miscounted)))
    assert prop.status == "proposed", prop.reason
    wrong_ctx = miscounted.replace("     return path.read_text()", "     return path.read_bytes()")
    prop2 = propose_patch(finding(), snap, FakeBackend(_reply(wrong_ctx)))
    assert prop2.status == "rejected" and "does not match the snapshot" in prop2.reason


# ---- review findings (2026-12-14): stored diff == checked diff; scope and placement --------------

def _apply_with_patch_tool(root: Path, diff: str) -> str:
    work = root.parent / "patchtool"
    shutil.copytree(root, work)
    r = subprocess.run(["patch", "-p1", "--forward", "--batch"], input=diff, text=True, cwd=work,
                       capture_output=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return (work / "app" / "docs.py").read_text()


@pytest.mark.skipif(shutil.which("patch") is None, reason="patch tool not installed")
def test_stored_diff_applies_with_patch_tool_to_the_checked_result(snap):
    """A miscounted header made git apply/patch silently drop changes from the raw model diff."""
    raw = ("--- a/app/docs.py\n+++ b/app/docs.py\n@@ -6,2 +6,2 @@\n def read_doc(name):\n"
           "-    path = BASE / name\n+    path = (BASE / name).resolve()\n"
           "+    if BASE.resolve() not in path.parents:\n+        raise ValueError(\"outside\")\n"
           "     return path.read_text()\n")
    prop = propose_patch(finding(), snap, FakeBackend(_reply(raw)))
    assert prop.status == "proposed", prop.reason
    expected = apply_to_isolated_copy(snap, parse_unified_diff(raw), ["app/docs.py"])["app/docs.py"]
    assert _apply_with_patch_tool(snap, prop.diff) == expected and "raise ValueError" in expected


@pytest.mark.parametrize("diff,needle", [
    (GOOD_DIFF + GOOD_DIFF, "repeated file header"),
    ("--- a/app/docs.py\n+++ b/app/docs.py\n@@ -6,2 +6,2 @@\n def read_doc(name):\n-    path = BASE / name\n+    path = 1\n"
     "@@ -6,2 +6,2 @@\n     path = BASE / name\n-    return path.read_text()\n+    return 2\n", "out of order or overlapping"),
    ("--- a/app/docs.py\n+++ b/app/docs.py\n@@ -5,0 +5,1 @@\n+EVIL = 1\n", "no context line"),
    (GOOD_DIFF.replace("@@ -6,3 +6,5 @@", "@@ -900,3 +900,5 @@"), "lines away"),
])
def test_ambiguous_or_unsafe_placement_is_rejected(snap, diff, needle):
    prop = propose_patch(finding(), snap, FakeBackend(_reply(diff)))
    assert prop.status == "rejected" and needle in prop.reason, prop.reason


def test_symlinked_file_is_never_read_into_the_prompt(tmp_path):
    root = tmp_path / "snap"
    (root / "app").mkdir(parents=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CONTENT")
    (root / "app" / "docs.py").symlink_to(secret)
    fb = FakeBackend(_reply(GOOD_DIFF))
    prop = propose_patch(finding(), root, fb)
    assert prop.status == "rejected" and fb.messages is None  # refused before any model call


def test_canonical_diff_line_numbers_ignore_exotic_separators():
    """SEC-018 review: str.splitlines breaks on \\x0c / \\u2028; headers must count "\\n" lines only."""
    from security_agent.remediation import canonical_diff
    orig = "".join(f"x{i} = {i}\n" for i in range(1, 31)).replace("x3 = 3", "s = 'a\x0cb c'")
    new = orig.replace("x20 = 20", "x20 = 200")
    diff = canonical_diff({"m.py": orig}, {"m.py": new})
    assert "@@ -17,7 +17,7 @@" in diff


def test_canonical_diff_marks_missing_final_newline_and_reparses():
    """Re-review S5: a last line without "\\n" must not fuse with the next file header."""
    from security_agent.remediation import canonical_diff, parse_unified_diff
    diff = canonical_diff({"a.py": "x\ny", "b.py": "1\n"}, {"a.py": "x\nz", "b.py": "2\n"})
    assert "\\ No newline at end of file\n--- a/b.py" in diff
    assert [p.path for p in parse_unified_diff(diff)] == ["a.py", "b.py"]


NO_CONTEXT = '''--- a/app/docs.py
+++ b/app/docs.py
@@ -7,1 +7,3 @@
-    path = BASE / name
+    path = (BASE / name).resolve()
+    if BASE.resolve() not in path.parents:
+        raise ValueError("path outside BASE")
'''


def test_hunk_without_context_is_accepted_only_when_removed_lines_are_unique(snap, tmp_path):
    """Models often omit context lines; the removed lines then anchor the hunk, but only if unique."""
    out = apply_to_isolated_copy(snap, parse_unified_diff(NO_CONTEXT), ["app/docs.py"])["app/docs.py"]
    assert "resolve()" in out and "    path = BASE / name\n" not in out
    dup = tmp_path / "dup"
    shutil.copytree(snap, dup)
    f = dup / "app" / "docs.py"
    f.write_text(f.read_text() + "\n\ndef other(name):\n    path = BASE / name\n    return path\n")
    with pytest.raises(PatchError, match="not unique"):
        apply_to_isolated_copy(dup, parse_unified_diff(NO_CONTEXT), ["app/docs.py"])


def test_context_line_missing_its_leading_space_must_still_match(snap):
    unprefixed = GOOD_DIFF.replace("\n def read_doc(name):", "\ndef read_doc(name):")
    out = apply_to_isolated_copy(snap, parse_unified_diff(unprefixed), ["app/docs.py"])["app/docs.py"]
    assert "resolve()" in out
    wrong = GOOD_DIFF.replace("\n def read_doc(name):", "\ndef read_document(name):")
    with pytest.raises(PatchError, match="does not match"):
        apply_to_isolated_copy(snap, parse_unified_diff(wrong), ["app/docs.py"])
