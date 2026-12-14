#!/usr/bin/env bash
# Run from the project root BEFORE the first `git push`. Read-only: it only inspects what git would commit.
# Exit code 0 = nothing suspicious found; 1 = stop and look.
set -u
fail=0
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not a git repository yet: run 'git init' first"; exit 1
fi
echo "1) .env must be ignored:"
if git check-ignore -q .env; then echo "   ok: .env is ignored"; else echo "   STOP: .env is NOT ignored"; fail=1; fi
echo "2) files that would be committed and look sensitive:"
bad=$(git ls-files --cached --others --exclude-standard | grep -E '(^|/)\.env($|\.)|\.pem$|\.key$|(^|/)\.devstate/|(^|/)\.venv/|(^|/)\.claude/|secrets\.toml$' | grep -v '^\.env\.example$' || true)
if [ -n "$bad" ]; then echo "   STOP:"; echo "$bad" | sed 's/^/     /'; fail=1; else echo "   ok: none"; fi
echo "3) API-key-like strings in files that would be committed:"
# Obviously fake test keys (alphabet sequences; PyGoat's fixture AKIA1234567890ABCDEF) are ignored; anything else that looks like a key stops the push.
hits=$(git ls-files --cached --others --exclude-standard -z \
  | xargs -0 grep -oE 'sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{40,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}' 2>/dev/null \
  | grep -viE 'abcdefghijklmnop|^[^:]*:AKIA1234567890ABCDEF$' | cut -d: -f1 | sort -u || true)
if [ -n "$hits" ]; then echo "   STOP: check these files:"; echo "$hits" | sed 's/^/     /'; fail=1; else echo "   ok: none"; fi
echo "4) size: $(git ls-files --cached --others --exclude-standard | wc -l | tr -d ' ') files would be committed"
[ $fail -eq 0 ] && echo "RESULT: ok to commit/push" || echo "RESULT: STOP - fix the items above first"
exit $fail
