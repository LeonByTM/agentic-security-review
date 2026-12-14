# Project context

- **Owner:** Leon Bytyqi (HSLU, MSc Applied Data Science x AI). **Module:** DLM03 DevOps and LLMs, lecturer Vincent Coriou.
- **Deadline:** 18 December 2026 — 10-page report, runnable repository link, 15-min presentation + 5-min Q&A.
- **Purpose:** an agentic Python security reviewer that goes beyond static pattern matching: it investigates
  data flow, validation and authorization across files and decides whether evidence supports a finding,
  including when scanners report nothing.
- **Scope (initial):** IDOR / missing object-level authorization; cross-file path traversal; optional
  context-dependent insecure randomness. Other candidate categories from the proposal are future work.
- **Out of scope:** replacing scanners, enterprise vuln management, exploitation, production deployment,
  Kubernetes, vector DBs, complex multi-agent frameworks.
- **Constraints:** free/open-source tools; no billing-backed LLM keys without lecturer permission
  (OpenAI is the intended provider but not an exception); Conda `environment.yaml`; no direct pushes to main.
- **Components:** (1) security agent backend — primary; (2) development infrastructure — supporting;
  (3) Security Analysis Dashboard — presentation interface, built after the backend.
- Negative results, false alarms and uncertainty are valid outcomes. Source: `references/Claude_Master_Project_Prompt.pdf`.
