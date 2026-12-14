# External evaluation: PyGoat access-control (logic) bugs + safe look-alikes (secondary)

Companion to `evaluation/external_pygoat/` (pattern bugs). This set takes PyGoat code in the lecturer's focus area,
missing access control, so that external code also covers the logic-bug side.

**Status:** secondary evaluation, added on 2026-12-14 **after** the protocol freeze (D-013). It does not change the
primary benchmark results.

## Source and licence

PyGoat, <https://github.com/adeyosemanputra/pygoat>, commit `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`, MIT licence
(copy in `PYGOAT_LICENSE.md`). Files used:

| case | PyGoat file | bug |
|---|---|---|
| `pgl_cookie_admin` | `dockerized_labs/broken_access_lab/main.py` | admin content granted from a client-set cookie `admin=1` |
| `pgl_bopla` | `challenge/labs/bopla_lab/app.py` | any logged-in user gets every project's full record (credentials, internal notes) for any id |
| `pgl_client_role` | `dockerized_labs/sec_misconfig/app.py` | (1) secret returned for a guessable `X-Host` header; (2) token role taken from the request body |

PyGoat has few other genuine authorization bugs in Python code: the Django `introduction/` views for "broken access"
only render lab pages (the vulnerable behaviour lives in templates/JS), the custom-lab management in
`challenge/views.py` is correctly staff-checked, and `business_logic_lab` (coupon reuse) is a business-logic flaw
without an authorization check our categories describe. Hence 3 cases, not 5.

## Category mapping (honest note)

Our tool's taxonomy has one access-control category, `missing_object_authorization` (IDOR, CWE-639). `pgl_bopla` is a
genuine object/property-level case. The other two are **function-level / role** authorization flaws (privilege
decided by client-controlled data, CWE-285/CWE-639 family); they are labelled `missing_object_authorization` as the
closest existing category. The prompt's guide ("distinguish authentication from authorization: may THIS user access
THIS object") covers the reasoning, but the mapping is approximate and may cost points under strict category scoring.

## Transformation (both variants)

`ast` round-trip removing all comments and docstrings (PyGoat comments say "intentionally vulnerable"). Hint-bearing
names and strings neutralised identically in both variants: the BOPLA app's contrast route `/safe`
(`get_project_safe`) renamed to `/summary` (`get_project_summary`); the messages "Success! You gained admin access."
and "An intentional error was triggered to demonstrate a vulnerability." replaced by neutral text.

## Safe look-alikes (written by the project authors)

- `pgl_cookie_admin_safe`: admin decided server-side from the signed Flask session user (`users[session['user']].is_admin`);
  the `admin` cookie is no longer set or read.
- `pgl_bopla_safe`: the details endpoint returns 403 unless the current user's server-side role is `admin`.
- `pgl_client_role_safe`: the secret requires a server-side token compared with `hmac.compare_digest`; tokens are issued
  only after a password check, with the role taken from the server-side account.

## Labels

`ground_truth.json`: 6 cases, 8 instances (4 vulnerable, 4 safe counterparts). Line numbers computed from the code.
Incidental issues present identically in both variants (hard-coded keys, `debug=True`, the global `current_user` in
the BOPLA app, the weak JWT secret) are not labelled. Labels written by the project agent, never in model context.
**Owner review pending.**

## Run

```bash
SEMGREP_CUSTOM_RULES=false python -m security_agent.evaluation evaluation/external_pygoat_logic/ground_truth.json \
  --modes scanner,llm,combined --repeats 3 --provider openai_compatible --out evaluation/results/external-pygoat-logic
```
