# Remediation demo set (illustrative)

Six small Python apps (`cases/`) with 14 bugs planted by the project authors (`planted.json`), used to demonstrate
the full chain: scanners (mode A) and agent (mode C) find bugs → SEC-016 proposes a patch for each confirmed finding
→ SEC-017 verifies it with a generated regression test in the sandbox → all patches are applied to a copy → mode A
and mode C scan the patched copy again.

This is **not** a benchmark: we wrote both the bugs and the tool, 11 of 14 bugs are classic scanner patterns, and the
set was used while improving the patch parser (SEC-016) and the remediation prompt. `planted.json` is used only for
scoring and never enters model context.

Run: `python scripts/remediation_demo.py` (needs the configured model, Semgrep/Bandit, macOS sandbox-exec and
`pip install -r requirements-verify.txt`). Results: `evaluation/results/remediation-demo/demo-<timestamp>/`.

## Runs on 2026-12-14 (gpt-4.1-mini)

| run | change before the run | found (scanner / agent / either) | patch proposed | verified | still reported after (scanner / agent) |
|---|---|---|---|---|---|
| demo-20261214T144237Z | — | 10 / 11 / 12 | 6 | 2 | 7 / 6 |
| demo-20261214T145631Z | parser accepts unambiguous context-free hunks | 10 / 10 / 11 | 10 | 1 | 2 / 3 |
| demo-20261214T151504Z | prompt: no new dependencies; "patch breaks import" verdict | 10 / 11 / 12 | 10 | 3 | 4 / 3 |

Run-to-run variation is large (model nondeterminism). A bug no longer reported after patching is evidence, not proof,
that it was fixed; "verified" requires a generated test that fails before and passes after the patch.
Scanners did not flag the disabled TLS check (`ssl.CERT_NONE`; Bandit B501 covers `requests(verify=False)` only).

## Loop: patch and re-scan up to 3 rounds (demo-20261214T164243Z, `--rounds 3`)

Each round: scan (mode A + mode C) → patch every finding the agent confirms → next round scans the patched code;
stops early when the agent confirms nothing.

| scan | planted bugs reported (scanner / agent / either) |
|---|---|
| round 0 (original) | 10 / 11 / 12 |
| after 1 patch round | 4 / 2 / 4 |
| after 2 patch rounds | 3 / 2 / 3 |
| after 3 patch rounds | 2 / 0 / 2 |

Patches proposed for 11/14 bugs; verified by a generated regression test: 2 (notes-idor, report-eval). Rounds needed:
notes_app 1, file_portal and report_builder 2, account_service and backup_tool 3; link_preview needed none (the agent
confirmed nothing there).

Checked by hand afterwards (final code rebuilt from the stored diffs): every patched module still imports; the
account service still registers, logs in, rejects a wrong password and resets passwords (with `SECRET_KEY` set: the
fix moved the hard-coded key to an environment variable, which is also why generated tests failed in the sandbox).
Remaining reports: `backup-cmdi` — the injection is fixed (list arguments, no `shell=True`) but Bandit still reports
B603/B404 (any subprocess use), a scanner false alarm; `preview-ssrf` was never confirmed by the agent, so it was never
patched. Never found by either: `backup-tar`, `preview-tls`. One patch left harmless dead code (`return True` twice).
