# Requirements (course and lecturer)

Summary of the supplied brief (sections 01–02). The originals (proposal PDF, Lecture 01 slides, Vincent's
email) were **not** supplied with this package; this is a summary of the summary in the brief.

## Course (DLM03, Lecture 01)
- Original LLM-based agentic application automating a DevOps workflow in Python; you must be able to explain it.
- Project = 75 % of grade (exam 25 %). Milestone 2 due 18 Dec 2026: 10-page report, runnable repo, 15+5 min.
- Grading: functionality, utility, usability, analysis (fair analysis of what works/fails > perfect claims).
- Repo with README.md and environment.yaml (Conda); reproducible; meaningful Git history; no direct push to main.
- Report: introduction/motivation, architecture/design, implementation, results/evaluation, limitations, conclusion.
- Free/open-source tools; no billing-backed LLM API keys.

## Lecturer feedback (Vincent)
- Approved: scanner + agent design; compare scanner alone, LLM alone, combined.
- Scanners do conventional detection; the LLM investigates provenance, sanitization, reachability.
- Focus on 2–3 hard cases: missing access control (invoice ownership), cross-function/file flows
  (path traversal/SSRF/SQLi), context-dependent findings (randomness/hashing/logs).
- Bandit + Semgrep (Semgrep MCP where practical); verify real coverage for the versions used.
- Prioritize PR review comments via GitHub Actions; GitHub MCP with narrow tools where useful;
  pre-commit hook only as extension.
- Evaluation sources: PyGoat and independently created safe look-alikes. Sparse scanner results are part of the question.
- Bonus: concrete patches verified in an isolated workspace with regression tests.
