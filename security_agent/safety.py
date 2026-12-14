"""Path confinement and secret redaction helpers (security boundaries, docs/SECURITY.md)."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath


class PathViolation(ValueError):
    """Raised when a requested path escapes the approved root or is unsafe."""


def resolve_under(root: Path, relative: str) -> Path:
    """Resolve `relative` inside `root`. Rejects absolute paths, '..', and symlinks.

    Every component is checked with lstat so a symlink anywhere in the chain is refused,
    even if it would point back inside the root.
    """
    if not isinstance(relative, str) or not relative.strip():
        raise PathViolation("empty path")
    rel = relative.replace("\\", "/").strip()
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or "\x00" in rel:
        raise PathViolation(f"absolute or invalid path refused: {relative!r}")
    parts = PurePosixPath(rel).parts
    if any(p == ".." for p in parts):
        raise PathViolation(f"path traversal refused: {relative!r}")
    root_resolved = root.resolve()
    current = root_resolved
    for part in parts:
        if part in (".", ""):
            continue
        current = current / part
        if current.is_symlink():
            raise PathViolation(f"symlink refused: {relative!r}")
    resolved = current.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise PathViolation(f"path escapes root: {relative!r}")
    return resolved


# Files that must never be copied into a snapshot or sent to a model.
SECRET_FILE_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"(^|/)\.env(\..*)?$",
        r"\.pem$",
        r"\.key$",
        r"\.p12$",
        r"\.pfx$",
        r"(^|/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$",
        r"(^|/)\.netrc$",
        r"(^|/)\.pypirc$",
        r"(^|/)credentials(\.json)?$",
        r"(^|/)secrets?\.(json|ya?ml|toml)$",
        r"(^|/)\.git-credentials$",
    )
]


def is_secret_file(rel_path: str) -> bool:
    rel = rel_path.replace("\\", "/")
    if rel.endswith(".env.example"):
        return False
    return any(p.search(rel) for p in SECRET_FILE_PATTERNS)


_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"""(?i)((?:password|passwd|secret|api_?key|token|access_?key)\s*[:=]\s*['"])([^'"\n]{8,})(['"])"""
        ),
        r"\1[REDACTED]\3",
    ),
]


def redact(text: str) -> str:
    """Redact likely secrets before text leaves the process (e.g. to a model endpoint).

    Redaction is best-effort pattern matching, not a guarantee. Line structure is
    preserved for single-line secrets so line numbers remain meaningful.
    """
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"
