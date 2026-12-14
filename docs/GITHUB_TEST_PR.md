# SEC-015: GitHub test PR — step-by-step (owner)

Goal: prove on real GitHub that the `security-review` workflow runs on a pull request, finds a planted bug,
and runs **without write permissions and without secrets** (SEC-015 acceptance criterion: "fork PR code never runs
with write token or model secrets"). Takes about 15 minutes. Nothing here posts comments or uses the OpenAI key.

Everything below is typed by you; the agent prepared but did not run any git or GitHub command.

## 0. Before you start (once)

- **Rotate the OpenAI key** at platform.openai.com → API keys: delete the current key, create a new one, put the new one
  only into `.env` (never into `.env.example`). Reason: the old key was pasted into a chat and was also found in
  `.env.example` (blanked on 2026-12-14). Do this even if you skip everything else.
- Install the GitHub CLI if you want to use the `gh` commands (`brew install gh`, then `gh auth login`), or use the
  website instead.

## 1. Create an empty PRIVATE repository on GitHub

Website: github.com → New repository → name e.g. `agentic-security-review` → **Private** → do NOT add a README,
.gitignore or license (the project has them) → Create.

## 2. Put the project under git (in the project folder)

```bash
cd ~/Desktop/agentic-security-project
git config --global user.name "Your Name"
git config --global user.email "the-email-of-your-github-account"
bash scripts/build_git_history.sh      # ~15 logical commits in build order, real dates, secret checks before and after
```

The script stops if `.env` would be committed or the secret check fails. It also commits the cited result runs
(about 14 MB) in their own commit; they contain your local folder path (`/Users/<name>/...`) in run metadata. To
leave them out: `INCLUDE_RESULTS=0 bash scripts/build_git_history.sh`. Then check once more:

```bash
bash scripts/check_before_push.sh      # must end with "RESULT: ok to commit/push"
LLM_PROVIDER=mock .venv/bin/python -m pytest -p no:cacheprovider   # all tests still pass inside the repo
```

## 3. Push `main`

```bash
git remote add origin https://github.com/<your-user>/agentic-security-review.git
git push -u origin main
```

GitHub "push protection" may refuse a push that contains a secret — that is a good thing; tell Claude which file.

## 4. Repository settings (one-time, website)

Settings → Actions → General:
- "Actions permissions": allow actions (default is fine).
- "Workflow permissions": **Read repository contents** (not read and write).
- "Fork pull request workflows": keep **Require approval** enabled; "Send write tokens / secrets to workflows from fork
  pull requests" must stay **off**.
- Do NOT add any repository secrets.

Settings → Branches (or Rules → Rulesets) → add a rule for `main`: **Require a pull request before merging**
(course rule: no direct pushes to `main`). The very first push in step 3 is the only direct push — it creates the
branch; everything after it goes through pull requests.

## 4b. Turn on review comments (the lecturer's main integration wish)

Settings → Secrets and variables → Actions:
- **Secrets → New repository secret:** `OPENAI_API_KEY` = your NEW (rotated) key.
- **Variables → New repository variable:** `MODEL_NAME` = `gpt-4.1-mini`, and `SECURITY_REVIEW_PUBLISH` = `true`.

The second workflow (`security-review-publish`) then runs after the analysis, reviews only the folders your PR
changes with the agent, and posts the confirmed findings as review comments (COMMENT only; it never approves,
requests changes or merges). Cost: a few cents per PR. Without these settings nothing is posted.

## 5. Create the test PR with one planted bug

```bash
bash scripts/make_test_pr_branch.sh    # creates branch test/sec015-planted-bug with app/export.py (shell=True bug)
git push -u origin test/sec015-planted-bug
gh pr create --title "SEC-015 test: planted bug" --body "Test PR for the security-review workflow." --base main
```

(or open the PR on the website: "Compare & pull request").

## 6. Check the run (website → Actions → the "security-review" run)

Write down / screenshot for the report and SEC-015 evidence:
1. The run started on the PR and finished (green, or note which step failed).
2. In the "Set up job" log, "GITHUB_TOKEN Permissions" shows **Contents: read** only.
3. No secrets used: the workflow file references no `secrets.*`; `LLM_PROVIDER=mock` is in the job env.
4. Download the `security-review` artifact → `review-output/.../result.json` contains a `command_injection`
   finding in `app/export.py` line 8 (Bandit `B602`, severity high). Locally, the same scan finds exactly this
   (checked 2026-12-14).
5. A second run, "security-review-publish", follows. On the PR's "Files changed" tab a review comment from
   `github-actions` appears on `app/export.py` (command injection), with the evidence and the caveat. Screenshot it:
   this is the demo moment.

Then tell Claude the result (or paste the run URL); it records the evidence in `project/tickets/SEC-015.json`.

## If the run fails

- Most likely step: "Unit tests" (`python -m pytest` on Ubuntu). Some tests need macOS (`sandbox-exec`) and skip
  themselves; if another test fails only on Linux, send Claude the log lines — the fix is small and does not need
  another PR to `main` to be reviewed by you first.
- "Fetch pinned Semgrep rules" needs network on the runner, which GitHub provides.
- A failed run is still useful evidence for permissions (step 6.2/6.3) — record it honestly.

## Afterwards

- Close the PR without merging (it contains a deliberate bug): `gh pr close <number> --delete-branch`.
- `git switch main` locally.
