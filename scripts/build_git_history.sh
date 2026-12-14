#!/usr/bin/env bash
# Build the initial git history as logical commits in the order the project was built (one per component /
# ticket group). Commits carry the real current date: no backdating. Run once, in the project root, after
#   git config --global user.name "Your Name"; git config --global user.email "you@example.com"
# Nothing is pushed. Afterwards: bash scripts/check_before_push.sh, add the remote, push main once.
set -euo pipefail
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
if [ -d .git ] && git rev-parse -q --verify HEAD >/dev/null; then
  echo "this repository already has commits; not rewriting history"; exit 1
fi
git config user.name >/dev/null || { echo "set git user.name / user.email first"; exit 1; }
[ -d .git ] || git init -q -b main
bash scripts/check_before_push.sh || { echo "pre-commit secret check failed: stop"; exit 1; }
TRAILER="Co-Authored-By: Claude <noreply@anthropic.com>"  # most code was written with an AI coding agent

commit() {  # commit "<message>" <paths...>  (paths that do not exist are skipped; ignored files are never added)
  local msg="$1"; shift
  local existing=()
  for p in "$@"; do [ -e "$p" ] && existing+=("$p"); done
  [ ${#existing[@]} -gt 0 ] && git add -- "${existing[@]}"
  if git diff --cached --quiet; then echo "skip (nothing new): $msg"; return; fi
  if git diff --cached --name-only | grep -E '(^|/)\.env($|\.)' | grep -qv '\.env\.example$'; then echo "STOP: .env staged"; exit 1; fi
  if git diff --cached --name-only | grep -q '^project/tickets/' && ! "${PY:-.venv/bin/python}" -m devtools validate >/dev/null 2>&1; then
    echo "STOP: devtools validate fails"; exit 1; fi
  git commit -q -m "$msg" -m "$TRAILER"
  echo "committed: $msg"
}

commit "chore: project scaffolding, environment and agent instructions" \
  README.md START_HERE.md AGENTS.md CLAUDE.md AI_START_PROMPT.md pyproject.toml requirements.txt \
  requirements-verify.txt environment.yaml pytest.ini .gitignore .env.example .vscode .streamlit references
commit "docs: requirements, project context, architecture, plan and security model" \
  docs/PROJECT_CONTEXT.md docs/REQUIREMENTS.md docs/ARCHITECTURE.md docs/IMPLEMENTATION_PLAN.md \
  docs/DECISIONS.md docs/SECURITY.md docs/TESTING.md
commit "feat(core): finding schema, settings with paid-API gate, path safety, snapshots" \
  security_agent/__init__.py security_agent/__main__.py security_agent/findings.py security_agent/config.py \
  security_agent/safety.py security_agent/snapshot.py tests/__init__.py tests/application/__init__.py \
  tests/application/test_findings_schema.py tests/application/test_config_gate.py \
  tests/application/test_safety.py tests/application/test_snapshot.py
commit "feat(scanners): Bandit and Semgrep runners with pinned rules (mode A)" \
  security_agent/scanners.py security_agent/rules scripts/fetch_semgrep_rules.py tests/application/test_scanners.py
commit "feat(agent): LLM backends, prompts, tool loop, discovery and evidence validation (modes B and C)" \
  security_agent/llm.py security_agent/prompts.py security_agent/agent.py security_agent/tools.py \
  security_agent/discovery.py security_agent/code_index.py security_agent/evidence.py \
  tests/application/_recorded_replay.py tests/application/test_agent_loop.py \
  tests/application/test_agent_budget_and_scope.py tests/application/test_tools_and_discovery.py \
  tests/application/test_evidence.py tests/application/test_openai_wire.py tests/application/test_idor.py \
  tests/application/test_path_traversal.py tests/application/test_regression_categories.py
commit "feat(pipeline): three-mode pipeline, CLI, reports and comparison" \
  security_agent/pipeline.py security_agent/cli.py security_agent/report.py security_agent/compare.py \
  tests/application/test_pipeline.py examples
commit "feat(github): PR scope, review preview with validation, read-only Actions workflow" \
  security_agent/github .github tests/application/test_github_integration.py \
  tests/application/test_metrics_and_github.py
commit "feat(ui): Streamlit security dashboard" \
  security_ui tests/ui docs/SECURITY_DASHBOARD.md
commit "feat(evaluation): development set, benchmark labels, runner, statistics and failure analysis" \
  security_agent/evaluation.py evaluation/development evaluation/benchmark evaluation/demo_labels.json \
  evaluation/results/README.md scripts/stats.py scripts/failure_analysis.py scripts/sample_explanations.py \
  tests/application/test_evaluation_runner.py tests/application/test_stats_script.py docs/EVALUATION.md
commit "feat(remediation): patch proposals, sandboxed verification, GitHub suggestions, demo set" \
  security_agent/remediation.py security_agent/patch_verify.py tests/application/test_remediation.py \
  tests/application/test_patch_verify.py tests/application/test_suggestions.py evaluation/remediation_demo \
  scripts/remediation_demo.py scripts/remediation_exploratory.py
commit "feat(evaluation): external PyGoat set and pattern-vs-logic comparison" \
  evaluation/external_pygoat scripts/pattern_vs_logic.py
commit "feat(devtools): ticket workflow, owner authorization, autonomous runner, checkpoints and limits" \
  devtools project tests/development docs/AUTONOMOUS_DEVELOPMENT.md
commit "docs: report draft, demo guide, current state, handover, changelog and technical debt" \
  docs scripts/check_before_push.sh scripts/make_test_pr_branch.sh scripts/build_git_history.sh
commit "chore: remaining project files" .

# Cited result runs (evaluation/results/* is ignored by design; see docs/EVALUATION.md section 9). They contain
# absolute local paths (/Users/...) in run metadata but no keys. Set INCLUDE_RESULTS=0 to leave them out.
if [ "${INCLUDE_RESULTS:-1}" = "1" ]; then
  R=evaluation/results
  for d in benchmark-primary-stock benchmark-secondary-custom/eval-benchmark-20261214T111715Z \
           benchmark-gpt41mini-p4/eval-benchmark-20261214T090520Z remediation-demo external-pygoat; do
    [ -e "$R/$d" ] && git add -f -- "$R/$d"
  done
  if git diff --cached --quiet; then echo "skip: no result runs found"; else
    git commit -q -m "results: cited evaluation runs (primary, secondary, pilot, remediation demo, PyGoat)" \
      -m "Produced with: python -m security_agent.evaluation <labels> --modes scanner,llm,combined --repeats 3 --provider openai_compatible (see docs/EVALUATION.md); scripts/remediation_demo.py" \
      -m "$TRAILER"
    echo "committed: cited result runs"
  fi
fi
bash scripts/check_before_push.sh || echo "WARNING: re-check failed: do not push before fixing"

echo; git log --oneline | cat
echo; echo "Next: bash scripts/check_before_push.sh, then see docs/GITHUB_TEST_PR.md step 3."
