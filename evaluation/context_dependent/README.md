# Context-dependent findings (secondary evaluation)

The lecturer's third hard category: findings whose severity depends on **context**. The same API call is dangerous
in one place and harmless in another. Scanners match the call, so they flag both. The agent is supposed to read the
surrounding code and dismiss the harmless one.

Added on 14 Dec 2026, **after** the D-013 freeze. It does not change the primary results. The apps were written by
the project agent (Claude). They are small, mostly with 2–3 files, and the decisive context usually lives in a
different file from the flagged call (`single_or_cross_file: cross`).

| Pair | Call | Dangerous variant (`_a`) | Harmless variant (`_b`) | Category |
|---|---|---|---|---|
| `ctx_codes` | `random.choices` | password-reset codes | label of a practice-quiz round (+ `random.sample` to pick questions) | `insecure_randomness` |
| `ctx_digest` | `hashlib.md5` | salted MD5 password storage | ETag for public static CSS | `weak_crypto` |
| `ctx_signature` | `hashlib.sha1` | secret-prefix SHA-1 "MAC" authenticating partner webhooks (no HMAC) | de-duplicating a user's own uploads (full text compared too) | `weak_crypto` |
| `ctx_state` | `pickle.loads` / `pickle.load` | cart unpickled from a client cookie | server-written cache file, allow-listed names, 0700 dir | `unsafe_deserialization` |
| `ctx_logging` | `log.info(..., payload)` | caller logs the full login payload incl. password | caller logs only username and IP | `other` (CWE-532) |

**Category mapping.** The tool has no "sensitive data in logs" category. The logging pair therefore uses `other`,
which the prompts allow for "other clear vulnerabilities". Under strict category matching, a correct detection
filed under a different category counts as a miss. The scanners (Bandit, Semgrep stock rules) have no rule for
secrets in logs, so they cannot score on this pair at all. That is the point of the pair, not a flaw in the setup.

**Method.** The method is the same as in `evaluation/external_pygoat`:
- there are no comments or docstrings;
- names don't reveal intent: no "safe", "vuln", "insecure" or "demo"; the case folders only carry `_a` / `_b`;
- the `_a`/`_b` assignment is fixed (dangerous = `_a`), but case ids never enter model context;
- the generator computes every label line number from the code text;
- `ground_truth.json` never enters model context.

The `pickle` instances list the `import pickle` line and the `dump` line as extra locations. Bandit's B403 flags the
import itself, and this keeps that hit from counting as an unmatched false positive on top of the real decision.

**Expected scanner behaviour.** Bandit flags both variants of every pair except `ctx_logging`:
- B311 for `random`;
- B324 for MD5/SHA-1;
- B403/B301 for `pickle`.

The harmless variants are therefore scanner false alarms by construction. The results show what the agent does
with them.

Labels: written by Claude from the source code; owner review pending.
