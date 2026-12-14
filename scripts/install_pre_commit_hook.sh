#!/usr/bin/env bash
# Install a plain git pre-commit hook (no extra package needed) that runs the fast Bandit check on staged Python
# files, excluding deliberately vulnerable code. Run once in the project root after `git init`.
set -eu
top=$(git rev-parse --show-toplevel)
hook="$top/.git/hooks/pre-commit"
if [ -e "$hook" ]; then echo "a pre-commit hook already exists at $hook; not overwriting"; exit 1; fi
cat > "$hook" <<'HOOK'
#!/usr/bin/env bash
# security pre-commit hook (installed by scripts/install_pre_commit_hook.sh)
files=$(git diff --cached --name-only --diff-filter=ACM -- '*.py' | grep -vE '^(evaluation/|examples/|tests/fixtures/)' || true)
[ -z "$files" ] && exit 0
py="$(git rev-parse --show-toplevel)/.venv/bin/python"; [ -x "$py" ] || py=python3
# shellcheck disable=SC2086
exec "$py" -m security_agent.precommit $files
HOOK
chmod +x "$hook"
echo "installed $hook (bypass once with: git commit --no-verify)"
