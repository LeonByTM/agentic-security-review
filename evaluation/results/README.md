# Evaluation results

Run outputs are written here (`python -m security_agent.evaluation ...`) and are git-ignored by default.
Commit a results folder only when it is a final, measured run you will cite in the report, together
with its `metrics.json`, `records.json`, `instances.csv` and the exact command used.

Measured runs (owner machine, `gpt-4.1-mini`): `benchmark-gpt41mini-p4/` is the 2026-12-14 **pilot** (custom Semgrep
rules on, before the protocol freeze); `benchmark-primary-stock/` is the **primary** run under the frozen protocol
(D-013, stock rules only). See docs/REPORT.md.
