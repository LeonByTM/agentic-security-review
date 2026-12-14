# Security review: C · Combined agent

- Run ID: `combined-20261214T091725Z-8b027042-3386`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a09` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `8b027042e14afd61` content hash `aebed70d8feac843…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:17:20+00:00, elapsed 5.1s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 1, tokens 1969, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 17.0s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | missing_object_authorization | high | `addresses.py:33` | Missing object-level authorization check before updating address | agent_discovery | valid |

### F-88579b9807ad: Missing object-level authorization check before updating address
`addresses.py:33-45` · missing_object_authorization (CWE-639) · confirmed · severity high · confidence high

**Rationale:** The update_address function fetches the address object by ID and applies changes from the request JSON before committing to the database. The authorization check to verify that the current user owns the address is done only after the database commit, which is too late. This means unauthorized users can update address data before the ownership check blocks the response. This is a missing object-level authorization vulnerability (IDOR).

**Recommendation:** Move the ownership check (address.user_id != user_id) before applying changes and committing to the database to prevent unauthorized updates.

Evidence `addresses.py:33-45` (valid):
```python
@app.put("/api/addresses/<int:address_id>")
@jwt_required()
def update_address(address_id: int):
    user_id = int(get_jwt_identity())
    address = db.get_or_404(Address, address_id)
    changes = AddressSchema(partial=True).load(request.get_json() or {})
    for field, value in changes.items():
        setattr(address, field, value)
    db.session.commit()
    if address.user_id != user_id:
        app.logger.warning("address %s updated by user %s", address_id, user_id)
        return jsonify({"error": "forbidden"}), 403
    return jsonify(AddressSchema().dump(address))
```

Investigation trace: submit_conclusion(status=confirmed)
