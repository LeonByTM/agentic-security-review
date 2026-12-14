# Remediation demo: find → patch → verify → re-scan

Illustrative only: 14 bugs planted by the project authors in 6 small apps (not a benchmark; we wrote both the bugs and the tool). Model gpt-4.1-mini; sandbox True; run 20261214T164243Z.

- Found before patching: scanner 10/14, agent (confirmed) 11/14, either 12/14
- Patch proposed: 11/14; verified by generated regression test: 2/14
- Still reported after patching: scanner 2/14, agent 0/14
- Rounds: up to 3 (stop early when the agent confirms nothing)
  - round 0 scan: planted bugs reported (scanner / agent / either): 10 / 11 / 12
  - round 1 scan: planted bugs reported (scanner / agent / either): 4 / 2 / 4
  - round 2 scan: planted bugs reported (scanner / agent / either): 3 / 2 / 3
  - round 3 scan: planted bugs reported (scanner / agent / either): 2 / 0 / 2

A bug no longer reported after patching is evidence, not proof, that it was fixed.

| bug | category | scanner before | agent before | patch | verified | scanner after | agent after |
|---|---|---|---|---|---|---|---|
| account-md5 | weak_crypto | yes | yes | yes | – | – | – |
| account-random | insecure_randomness | yes | yes | yes | – | – | – |
| account-secret | hardcoded_secret | yes | yes | yes | – | – | – |
| backup-cmdi | command_injection | yes | yes | yes | – | yes | – |
| backup-tar | path_traversal | – | – | – | – | – | – |
| portal-traversal | path_traversal | – | yes | yes | – | – | – |
| portal-pickle | unsafe_deserialization | yes | yes | yes | – | – | – |
| preview-tls | tls_verification_disabled | – | – | – | – | – | – |
| preview-ssrf | ssrf | yes | – | – | – | yes | – |
| notes-idor | missing_object_authorization | – | yes | yes | yes | – | – |
| notes-sqli | sql_injection | yes | yes | yes | – | – | – |
| notes-debug | debug_mode | yes | yes | yes | – | – | – |
| report-yaml | unsafe_deserialization | yes | yes | yes | – | – | – |
| report-eval | code_execution | yes | yes | yes | yes | – | – |
