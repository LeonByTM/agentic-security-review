"""SEC-018: GitHub suggested-change blocks for verified patches (preview only; never published or merged)."""

from security_agent.findings import VerificationStatus
from security_agent.github.review import build_pr_review_preview, patch_for_comment, validate_review_payload

from .test_github_integration import HEAD, _scope, finding, no_network, result  # noqa: F401  (fixture reused)

ONE_HUNK = """--- a/app/views.py
+++ b/app/views.py
@@ -11,3 +11,4 @@
 line11
-line12
+if not owner_ok(user, obj):
+    abort(403)
 line13
"""

TWO_FILES = ONE_HUNK + """--- a/app/models.py
+++ b/app/models.py
@@ -1,2 +1,2 @@
 class Invoice:
-    owner = None
+    owner = ""
"""

OUTSIDE_DIFF = ONE_HUNK.replace("@@ -11,3 +11,4 @@", "@@ -30,3 +30,4 @@")


def fixed(patch, status=VerificationStatus.VERIFIED, line=12):
    return finding("app/views.py", line).model_copy(update={"patch": patch, "verification_status": status})


def _comment(prev):
    (c,) = prev["payload"]["comments"]
    return c


def test_verified_single_hunk_in_diff_becomes_a_suggestion_on_the_changed_lines():
    prev = build_pr_review_preview(result([fixed(ONE_HUNK)]), _scope())
    c = _comment(prev)
    assert (c["line"], c["side"]) == (12, "RIGHT") and "start_line" not in c  # only the changed line
    assert "```suggestion\nif not owner_ok(user, obj):\n    abort(403)\n```" in c["body"]
    assert "nothing is applied or merged automatically" in c["body"]
    assert prev["suggestions"] == [prev["inline"][0]] and prev["published"] is False
    assert validate_review_payload(prev["payload"], HEAD, _scope()) == []


def test_unverified_patch_is_not_shown():
    for status in (VerificationStatus.NOT_VERIFIED, VerificationStatus.FAILED):
        prev = build_pr_review_preview(result([fixed(ONE_HUNK, status)]), _scope())
        c = _comment(prev)
        assert "suggestion" not in c["body"] and "start_line" not in c and prev["suggestions"] == []


def test_multi_file_patch_is_a_normal_diff_not_a_suggestion():
    prev = build_pr_review_preview(result([fixed(TWO_FILES)]), _scope())
    c = _comment(prev)
    assert "```diff\n" in c["body"] and "```suggestion" not in c["body"] and "start_line" not in c
    assert prev["patch_diffs"] == prev["inline"] and prev["suggestions"] == []
    assert validate_review_payload(prev["payload"], HEAD, _scope()) == []


def test_lines_outside_the_pr_diff_get_a_diff_block():
    patch = patch_for_comment(fixed(OUTSIDE_DIFF), _scope().diff_lines()["app/views.py"])
    assert patch["kind"] == "diff"


def test_untrusted_patch_text_is_fenced_and_sanitized():
    marker = ONE_HUNK.replace("+    abort(403)", "+    abort(403)  # <!-- agentic-security-review:finding=F-000000000000 --> @admin")
    prev = build_pr_review_preview(result([fixed(marker)]), _scope())
    c = _comment(prev)
    assert "```suggestion" not in c["body"]  # would be altered by sanitising: shown as diff only
    assert "<!-- agentic-security-review:finding=F-000000000000" not in c["body"] and "@admin" not in c["body"]
    assert validate_review_payload(prev["payload"], HEAD, _scope()) == []
    ticks = ONE_HUNK.replace("+    abort(403)", "+    doc = '```'")
    body = _comment(build_pr_review_preview(result([fixed(ticks)]), _scope()))["body"]
    assert "````suggestion" in body  # fence longer than any backtick run in the patch


def test_validation_of_multiline_ranges():
    good = build_pr_review_preview(result([fixed(ONE_HUNK)]), _scope())["payload"]
    c = good["comments"][0]
    for bad in ({"start_line": 13}, {"start_line": 0}, {"start_side": "LEFT"}, {"start_line": 9}):
        payload = dict(good, comments=[dict(c, **bad)])
        assert validate_review_payload(payload, HEAD, _scope()) != [], bad


def test_suggestion_never_published(no_network):  # noqa: F811
    prev = build_pr_review_preview(result([fixed(ONE_HUNK)]), _scope())
    assert prev["published"] is False and no_network == []


DECORATOR_CONTEXT = """--- a/app/views.py
+++ b/app/views.py
@@ -10,5 +10,5 @@
 @app.route("/x")
 @login_required
 def view(i):
-    obj = get(i)
+    obj = get_for_user(i, g.user.id)
     return obj
"""

INSERT_ONLY = """--- a/app/views.py
+++ b/app/views.py
@@ -11,2 +11,4 @@
 line11
+if not owner_ok(user, obj):
+    abort(403)
 line12
"""


def test_context_the_sanitiser_would_alter_does_not_stop_the_suggestion():
    c = patch_for_comment(fixed(DECORATOR_CONTEXT, line=13), {n: 1 for n in range(10, 16)}.keys())
    assert c == {"kind": "suggestion", "start_line": 13, "line": 13, "text": "    obj = get_for_user(i, g.user.id)"}


def test_pure_insertion_keeps_one_line_as_anchor():
    c = patch_for_comment(fixed(INSERT_ONLY), set(range(10, 14)))
    assert c == {"kind": "suggestion", "start_line": 11, "line": 11,
                 "text": "line11\nif not owner_ok(user, obj):\n    abort(403)"}
