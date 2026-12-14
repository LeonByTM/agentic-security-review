# Implementation plan

Chapters and dependencies are defined in `project/chapters.json` and `project/tickets/*.json`
(34 original tickets + 3 proposed UI tickets). Use `python -m devtools chapters` for live counts.

| Ch | Title | Scope | Tickets |
|---|---|---|---|
| 01 | Development Foundation | enabling | DEV-001…004 |
| 02 | Autonomous Development Engine | enabling | DEV-005…009 |
| 03 | Security Agent Foundation | core | SEC-001…004 |
| 04 | Agentic Investigation | core | SEC-005…008 |
| 05 | Security Capabilities | core (SEC-011 optional) | SEC-009…012 |
| 06 | GitHub Integration | core | SEC-013…015 |
| 07 | Scientific Evaluation | core | EVAL-001…004 |
| 08 | Automated Remediation | optional | SEC-016…018 |
| 09 | Final Deliverables | core | DOC-001…003 |
| 10 | Security Analysis Dashboard | proposed extension | UI-001…003 |

## Recommended order to the deadline (18 Dec 2026)
1. **SEC-001** on your machine: `conda env create`, `check`, choose a permitted model (local Ollama or
   lecturer-approved), one `--probe-model`.
2. **SEC-009 / SEC-010** with a real model on the development set; fix prompt/tool issues found; add
   `test_idor.py` / `test_path_traversal.py` with recorded outputs.
3. **EVAL-001/002:** write the held-out benchmark (aim 10+10 per category; smaller is acceptable), freeze
   the protocol.
4. **EVAL-003/004:** run A/B/C (≥3 repeats for B/C), commit measured results.
5. **SEC-013…015:** PR workflow (read-only analysis job working first; publishing only if time permits).
6. **UI-003 / DOC-001…003:** demo rehearsal with real runs, report, presentation.
Optional only after core: SEC-011 evaluation, Chapter 08, Chapter 02 automation.
