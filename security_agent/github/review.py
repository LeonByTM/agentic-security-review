"""Evidence-backed PR review *preview* (SEC-014). Nothing here talks to the network.

`build_pr_review_preview` turns a `RunResult` plus the PR's `ChangedFileScope` into the body of a
GitHub "create a review" request (`POST /repos/{o}/{r}/pulls/{n}/reviews`) **without sending it**:

* only findings that are `confirmed` AND whose evidence was validated against the snapshot
  (`evidence_status == valid` with at least one `valid` evidence item) are eligible; everything else
  is listed in `excluded` with a reason and never appears in the payload;
* an eligible finding becomes an inline comment (`line`, `side: RIGHT`) when one of its lines is a
  head-side line visible in the PR diff; otherwise it is a file-level entry (changed file, outside
  the hunks) or a summary entry (file not changed by the PR), both in the review body;
* every comment carries a per-finding marker so a later publisher can skip duplicates;
* untrusted text is neutralised. Prose (model title/rationale/recommendation) is rendered inert:
  HTML is entity-escaped, markdown syntax (links, images, emphasis, backticks/fences, headings,
  tables) is backslash-escaped, URLs are not auto-linked, titles are one line. Source quotes sit in a
  code fence longer than any backtick run they contain. No HTML comments (cannot forge markers), no
  @-mentions (no notifications).

Publishing is deliberately **not implemented** in this package. `publish_preconditions` is a pure
check that a future, separately authorized publisher (SEC-015 `workflow_run` job with
`pull-requests: write`) must pass: explicit confirmation, a publishing token, an unchanged PR head
and a payload that re-validates. Such a publisher must **rebuild** the payload from validated results
rather than post a payload produced by the (untrusted) PR job: `validate_review_payload` checks
structure, positions and markers, not that every text was sanitised. The returned preview always has
`published: False`.
"""

from __future__ import annotations

import re
from typing import Iterable

from ..findings import (EvidenceStatus, Finding, InvestigationStatus, RunResult, VerificationStatus,
                        validate_relative_path)
from .scope import ChangedFileScope

COMMENT_MARKER = "<!-- agentic-security-review -->"
_FINDING_MARKER = "<!-- agentic-security-review:finding={id} -->"
_HEAD_MARKER = "<!-- agentic-security-review:head={sha} -->"
_MARKER_RE = re.compile(r"<!-- agentic-security-review:finding=(F-[0-9a-f]{12}) -->")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_MENTION_RE = re.compile(r"(?<![\w.​])@(?=[A-Za-z0-9-])")
_ANY_MARKER_RE = re.compile(r"<!--.*?-->", re.S)
_MD_SPECIAL_RE = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_URL_RE = re.compile(r"(?i)\b(https?|ftp|mailto|javascript|data|www)(:|\.)")
ALLOWED_EVENT = "COMMENT"  # never APPROVE / REQUEST_CHANGES
MAX_INLINE_COMMENTS = 30
MAX_COMMENT_BODY = 6000
MAX_REVIEW_BODY = 60000


# ---- eligibility -----------------------------------------------------------------------------

def exclusion_reason(f: Finding) -> str | None:
    """None if the finding may be commented on, else why not."""
    if f.status != InvestigationStatus.CONFIRMED:
        return f"status {f.status.value}: only confirmed findings are commented"
    if f.evidence_status != EvidenceStatus.VALID:
        return f"evidence not validated (evidence_status={f.evidence_status.value})"
    if not any(ev.status == EvidenceStatus.VALID for ev in f.evidence):
        return "no validated evidence item"
    return None


# ---- sanitising untrusted text -----------------------------------------------------------------

def sanitize_code(text: str, limit: int = 3000) -> str:
    """For text placed inside a code fence (rendered literally): no markers, no mentions."""
    text = (text or "").replace("<!--", "&lt;!--").replace("-->", "--&gt;")
    text = _MENTION_RE.sub("@​", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def sanitize_text(text: str, limit: int = 3000, *, single_line: bool = False) -> str:
    """Render untrusted prose inert in GitHub markdown.

    HTML is entity-escaped (no tags, no comments/markers), markdown syntax is backslash-escaped (no
    links, images, emphasis, code spans or fences, headings, tables, quotes), URLs are defanged
    (`https[:]//`, `www[.]`) so nothing is auto-linked, and @-mentions cannot notify.
    `single_line` folds newlines (titles).
    """
    text = (text or "")[: limit * 2]
    if single_line:
        text = " ".join(text.split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_SPECIAL_RE.sub(r"\\\1", text)
    text = _URL_RE.sub(lambda m: m.group(1) + ("\\[:\\]" if m.group(2) == ":" else "\\[.\\]"), text)  # defang
    text = _MENTION_RE.sub("@​", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _fence(code: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    return "`" * max(3, longest + 1)


def finding_marker(f: Finding) -> str:
    return _FINDING_MARKER.format(id=f.id)


def extract_markers(comments: Iterable[str | dict], *, bot_login: str | None = None) -> set[str]:
    """Finding ids already present in the bot's own earlier review comments (duplicate suppression).

    Items may be GitHub comment objects (`{"user": {"login": ...}, "body": ...}`): only comments whose
    author is `bot_login` count, so a PR author cannot pre-post a marker to suppress the bot's comment
    on their own finding (finding ids are predictable). Plain strings are taken as bodies the caller
    has already filtered to the bot's own comments.
    """
    found: set[str] = set()
    for c in comments:
        if isinstance(c, dict):
            login = (c.get("user") or {}).get("login") if isinstance(c.get("user"), dict) else None
            if not bot_login or login != bot_login:
                continue
            body = c.get("body")
        else:
            body = c
        found |= set(_MARKER_RE.findall(body if isinstance(body, str) else ""))
    return found


# ---- suggested changes (SEC-018) ------------------------------------------------------------------

SUGGESTION_NOTE = ("_Suggested change: proposed by the model and verified only in an isolated copy (a generated "
                   "regression test failed before and passed after). Review before applying; nothing is applied or "
                   "merged automatically._")


def patch_for_comment(f: Finding, diff_lines: set[int]) -> dict | None:
    """How a finding's verified patch can be shown: a GitHub suggestion, a plain diff, or nothing.

    Only a patch that was verified in isolation (`verification_status == verified`, SEC-017) is shown. A
    single-hunk patch of the finding's own file whose replaced lines all lie in the PR diff becomes a
    `suggestion` block anchored on exactly those lines; any other verified patch (several files or hunks,
    lines outside the diff, text the sanitiser would alter) is shown as a normal diff, never as a suggestion.
    """
    if not f.patch or f.verification_status != VerificationStatus.VERIFIED:
        return None
    from ..remediation import PatchError, parse_unified_diff
    try:
        patches = parse_unified_diff(f.patch)
    except PatchError:
        return None
    shown = sanitize_code(f.patch, 2500)
    if shown != f.patch[:2500] or len(f.patch) > 2500:
        shown += "\n# (patch shown abridged or sanitised; see the full stored patch)"
    diff_text = {"kind": "diff", "text": shown}
    if len(patches) != 1 or patches[0].path != f.path or len(patches[0].hunks) != 1:
        return diff_text
    h = patches[0].hunks[0]
    # Only the changed lines go into the suggestion (a pure insertion keeps one neighbouring line as its anchor):
    # unchanged context would have to match the sanitiser byte for byte, and a decorator line starting with
    # "@" never does.
    changed = [i for i, ln in enumerate(h.lines) if ln[0] in "+-"]
    if not changed:
        return diff_text
    lo, hi = changed[0], changed[-1]
    if not any(h.lines[i][0] == "-" for i in range(lo, hi + 1)):
        if lo > 0:
            lo -= 1
        elif hi + 1 < len(h.lines):
            hi += 1
    lines = h.lines[lo:hi + 1]
    old_lines = [ln for ln in lines if ln[0] in " -"]
    if not old_lines:
        return diff_text
    start = h.old_start + sum(1 for ln in h.lines[:lo] if ln[0] in " -")
    end = start + len(old_lines) - 1
    if not all(n in diff_lines for n in range(start, end + 1)):
        return diff_text
    replacement = "\n".join(ln[1:] for ln in lines if ln[0] in " +")
    if sanitize_code(replacement, 1500) != replacement:  # would be altered: a suggestion must be exact
        return diff_text
    return {"kind": "suggestion", "start_line": start, "line": end, "text": replacement}


def _patch_section(patch: dict | None) -> list[str]:
    if not patch:
        return []
    fence = _fence(patch["text"])
    lang = "suggestion" if patch["kind"] == "suggestion" else "diff"
    return ["", SUGGESTION_NOTE, f"{fence}{lang}", patch["text"], fence]


def comment_body(f: Finding, patch: dict | None = None) -> str:
    return _comment_with_patch(f, patch)[0]


def _comment_with_patch(f: Finding, patch: dict | None) -> tuple[str, bool]:
    """(body, whether the patch section was appended); the section is dropped whole, never cut."""
    base = _comment_body(f)
    section = "\n".join(_patch_section(patch))
    if section and len(base) + len(section) + 1 <= MAX_COMMENT_BODY:
        return base + "\n" + section, True
    return base, False


def _comment_body(f: Finding) -> str:
    ev = next(e for e in f.evidence if e.status == EvidenceStatus.VALID)
    parts = [
        finding_marker(f),
        f"**{sanitize_text(f.title, 200, single_line=True)}** — `{f.category.value}` "
        f"({sanitize_text(f.cwe or 'n/a', 40, single_line=True)}) · severity "
        f"**{f.severity.value}** · confirmed (confidence {f.confidence.value})",
        "",
        sanitize_text(f.rationale or f.description, 2500),
    ]
    quote = sanitize_code(ev.quote, 1500)
    fence = _fence(quote)
    parts += ["", f"Validated evidence `{ev.path}:{ev.start_line}-{ev.end_line}`:", f"{fence}python", quote, fence]
    if f.recommendation:
        parts += ["", f"**Suggested improvement:** {sanitize_text(f.recommendation, 1200)}"]
    parts += ["", "_Automated review. A confirmed finding is evidence-supported, not proof of exploitability._"]
    return "\n".join(parts)[:MAX_COMMENT_BODY]


# ---- positioning -------------------------------------------------------------------------------

def anchor_line(f: Finding, diff_lines: set[int]) -> int | None:
    """First line of the finding (then of its same-file validated evidence) that is in the diff."""
    for ln in range(f.start_line, f.end_line + 1):
        if ln in diff_lines:
            return ln
    for ev in f.evidence:
        if ev.status == EvidenceStatus.VALID and ev.path == f.path:
            for ln in range(ev.start_line, ev.end_line + 1):
                if ln in diff_lines:
                    return ln
    return None


# ---- preview -----------------------------------------------------------------------------------

def build_pr_review_preview(result: RunResult, scope: ChangedFileScope | None, head_sha: str | None = None, *,
                            existing_markers: Iterable[str] = (),
                            max_inline: int = MAX_INLINE_COMMENTS) -> dict:
    """Build (never send) a review payload for `result` on the PR described by `scope`."""
    snap = result.snapshot or {}
    analyzed = snap.get("head_sha") or snap.get("commit")
    head_sha = head_sha or (scope.head_sha if scope else None) or analyzed
    blockers: list[str] = []
    if not head_sha or not _SHA_RE.match(head_sha):
        blockers.append("no valid head commit SHA")
    if analyzed and head_sha and analyzed != head_sha:
        blockers.append(f"result analyzed commit {str(analyzed)[:12]}, not PR head {str(head_sha)[:12]}")
    inline_ok = scope is not None
    if scope is None:
        blockers.append("no PR changed-file scope: inline positions unknown")
    elif scope.head_sha and head_sha and scope.head_sha != head_sha:
        blockers.append("PR scope belongs to a different head commit")
        inline_ok = False
    if result.illustrative:
        blockers.append("illustrative mock output must never be published")
    if result.status in ("failed", "blocked"):
        blockers.append(f"run status {result.status}")

    diff_lines = scope.diff_lines() if (scope is not None and inline_ok) else {}
    seen = set(existing_markers)
    comments: list[dict] = []
    inline, file_level, summary_only, duplicates, over_limit = [], [], [], [], []
    suggestions: list[str] = []
    diff_patches: list[str] = []
    excluded: list[dict] = []
    for f in result.findings:
        why = exclusion_reason(f)
        if why:
            excluded.append({"id": f.id, "reason": why})
            continue
        if f.id in seen:
            duplicates.append(f.id)
            continue
        seen.add(f.id)
        line = anchor_line(f, diff_lines.get(f.path, set())) if inline_ok else None
        if line is not None and len(comments) < max_inline:
            patch = patch_for_comment(f, diff_lines.get(f.path, set()))
            body_text, shown = _comment_with_patch(f, patch)
            if shown and patch["kind"] == "suggestion":
                c = {"path": f.path, "line": patch["line"], "side": "RIGHT", "body": body_text}
                if patch["start_line"] < patch["line"]:
                    c.update(start_line=patch["start_line"], start_side="RIGHT")
                suggestions.append(f.id)
            else:
                c = {"path": f.path, "line": line, "side": "RIGHT", "body": body_text}
                if shown:
                    diff_patches.append(f.id)
            comments.append(c)
            inline.append(f)
        elif line is not None:
            over_limit.append(f)
        elif scope is not None and scope.contains_file(f.path):
            file_level.append(f)
        else:
            summary_only.append(f)

    body = [COMMENT_MARKER, _HEAD_MARKER.format(sha=head_sha or "unknown"),
            f"### Agentic security review ({result.mode})",
            f"Commit `{head_sha or 'unknown'}` · run `{result.run_id}` · status {result.status}",
            f"{len(inline)} inline · {len(over_limit)} in the diff over the inline limit · "
            f"{len(file_level)} in changed files outside the diff · "
            f"{len(summary_only)} outside the changed files · {len(excluded)} not eligible "
            "(unconfirmed or without validated evidence)"]
    if result.illustrative:
        body.append("> Illustrative mock output — not a model result.")

    def lines_for(items: list[Finding]) -> list[str]:
        return [f"- {finding_marker(f)}`{f.path}:{f.start_line}` {sanitize_text(f.title, 200, single_line=True)} "
                f"({f.category.value}, {f.severity.value})" for f in items[:30]]

    if over_limit:
        body += ["", f"Confirmed findings in the diff beyond the {max_inline}-comment inline limit:"] + \
            lines_for(over_limit)
    if file_level:
        body += ["", "Confirmed findings in changed files, outside the diff hunks:"] + lines_for(file_level)
    if summary_only:
        body += ["", "Confirmed findings outside the changed files:"] + lines_for(summary_only)
    if not (inline or over_limit or file_level or summary_only):
        body += ["", "No confirmed, evidence-validated findings to comment on."]
    body += ["", "_Automated review. A confirmed finding is evidence-supported, not proof of exploitability._"]
    payload = {"commit_id": head_sha or "", "event": ALLOWED_EVENT,
               "body": "\n".join(body)[:MAX_REVIEW_BODY], "comments": comments}
    if not blockers:
        blockers += validate_review_payload(payload, head_sha, scope)
    has_content = bool(inline or over_limit or file_level or summary_only)
    return {
        "payload": payload,
        "inline": [f.id for f in inline],
        "over_inline_limit": [f.id for f in over_limit],
        "suggestions": suggestions,
        "patch_diffs": diff_patches,
        "file_level": [f.id for f in file_level],
        "summary_only": [f.id for f in summary_only],
        "excluded": excluded,
        "duplicates": duplicates,
        "blocking_reasons": blockers,
        "publishable": not blockers and has_content,
        "published": False,
    }


# ---- validation (also for a future publisher that receives the payload as untrusted data) ------

def validate_review_payload(payload: dict, expected_head_sha: str | None,
                            scope: ChangedFileScope | None = None, max_comments: int = 50) -> list[str]:
    """Return a list of problems; empty means the payload is well-formed.

    Checks structure, event, commit, positions, size, mentions and markers: the review body may hold
    only the leading review marker, one head marker and at most one marker per finding; each comment
    exactly one leading finding marker and no other HTML comment. It does not prove every text was
    sanitised: a publisher must rebuild the payload from validated results, never post an untrusted one.
    """
    errs: list[str] = []
    if not isinstance(payload, dict):
        return ["payload is not an object"]
    extra = set(payload) - {"commit_id", "event", "body", "comments"}
    if extra:
        errs.append(f"unexpected payload keys: {sorted(extra)}")
    if payload.get("event") != ALLOWED_EVENT:
        errs.append("event must be COMMENT")
    if not expected_head_sha or payload.get("commit_id") != expected_head_sha:
        errs.append("commit_id does not match the expected head SHA")
    body = payload.get("body")
    if not isinstance(body, str) or len(body) > MAX_REVIEW_BODY or not body.startswith(COMMENT_MARKER):
        errs.append("review body missing, too long or without marker")
    elif _MENTION_RE.search(body):
        errs.append("review body contains an @-mention")
    else:
        errs += _marker_problems(body, "review body", review=True)
    comments = payload.get("comments")
    if not isinstance(comments, list) or len(comments) > max_comments:
        return errs + ["comments must be a list of at most %d items" % max_comments]
    diff = scope.diff_lines() if scope is not None else None
    for i, c in enumerate(comments):
        base_keys = {"path", "line", "side", "body"}
        if not isinstance(c, dict) or set(c) not in (base_keys, base_keys | {"start_line", "start_side"}):
            errs.append(f"comment {i}: unexpected shape")
            continue
        try:
            validate_relative_path(str(c["path"]))
        except ValueError:
            errs.append(f"comment {i}: unsafe path")
            continue
        if c["side"] != "RIGHT" or not isinstance(c["line"], int) or c["line"] < 1:
            errs.append(f"comment {i}: invalid position")
        elif "start_line" in c and (c.get("start_side") != "RIGHT" or type(c["start_line"]) is not int
                                    or not 1 <= c["start_line"] < c["line"]):
            errs.append(f"comment {i}: invalid multi-line range")
        elif diff is not None and not all(n in diff.get(c["path"], set())
                                          for n in range(c.get("start_line", c["line"]), c["line"] + 1)):
            errs.append(f"comment {i}: line {c['line']} of {c['path']} is not in the PR diff")
        b = c["body"]
        if not isinstance(b, str) or len(b) > MAX_COMMENT_BODY or not _MARKER_RE.match(b):
            errs.append(f"comment {i}: body missing, too long or without finding marker")
        elif _MENTION_RE.search(b):
            errs.append(f"comment {i}: body contains an @-mention")
        else:
            errs += _marker_problems(b, f"comment {i}", review=False)
    return errs


def _marker_problems(text: str, where: str, *, review: bool) -> list[str]:
    markers = _ANY_MARKER_RE.findall(text)
    if text.count("<!--") != len(markers) or text.count("-->") != len(markers):
        return [f"{where}: unbalanced HTML comment"]
    finding_ids = [m.group(1) for m in map(_MARKER_RE.fullmatch, markers) if m]
    if len(finding_ids) != len(set(finding_ids)):
        return [f"{where}: duplicate finding marker"]
    if review:
        heads = [m for m in markers if re.fullmatch(r"<!-- agentic-security-review:head=([0-9a-f]{40}|unknown) -->", m)]
        others = len(markers) - len(finding_ids) - len(heads) - markers.count(COMMENT_MARKER)
        if markers.count(COMMENT_MARKER) != 1 or len(heads) != 1 or others:
            return [f"{where}: unexpected HTML comment or marker"]
    elif len(markers) != 1:
        return [f"{where}: exactly one finding marker allowed"]
    return []


def publish_preconditions(preview: dict, *, confirm: bool, token: str | None,
                          current_head_sha: str | None, scope: ChangedFileScope | None = None) -> list[str]:
    """Pure check for a future, separately authorized publisher. Never publishes anything.

    Publishing may only happen when this returns []: explicit confirmation, a (separate, write-scoped)
    token, a preview without blockers, an unchanged PR head and a payload that re-validates.
    """
    reasons: list[str] = []
    if confirm is not True:
        reasons.append("explicit publish confirmation missing")
    if not token:
        reasons.append("no publishing token supplied")
    reasons += [f"preview blocked: {r}" for r in preview.get("blocking_reasons", [])]
    if not preview.get("publishable"):
        reasons.append("preview is not publishable")
    payload = preview.get("payload") or {}
    if not current_head_sha or payload.get("commit_id") != current_head_sha:
        reasons.append("PR head changed since the analysis (or unknown)")
    reasons += validate_review_payload(payload, current_head_sha, scope)
    return list(dict.fromkeys(reasons))
