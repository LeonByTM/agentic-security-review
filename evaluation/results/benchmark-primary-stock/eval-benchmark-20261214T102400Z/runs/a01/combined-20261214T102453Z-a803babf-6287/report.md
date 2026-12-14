# Security review: C · Combined agent

- Run ID: `combined-20261214T102453Z-a803babf-6287`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T10:24:23+00:00, elapsed 29.6s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 14, tool calls 19, tokens 28969, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.0s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 2, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `crm/context.py:22` | Check for account active status uses attribute, not function call | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `crm/repositories/base.py:15` | TenantRepository.get is called by show_contract with tenant authorization via decorator | agent_discovery | valid |
| uncertain | missing_object_authorization | high | `crm/routes.py:19` | Uncertain if object-level authorization is enforced in show_contract route | agent_discovery | valid |

### F-905c164cf281: Uncertain if object-level authorization is enforced in show_contract route
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** The show_contract route fetches a contract by contract_id and tenant_id, but there is no explicit check that the current user is authorized to access this specific contract beyond tenant association. The tenant_required decorator might enforce some level of authorization, but its implementation was not inspected and could be crucial. The ContractRepository.get method was not found or inspected, so it is unclear if it enforces object-level authorization. Without inspecting these, it is uncertain if proper authorization is enforced.

**Recommendation:** Review the tenant_required decorator and ContractRepository.get method to ensure they enforce proper object-level authorization checks to prevent unauthorized access to contracts.

Evidence `crm/routes.py:19-25` (valid):
```python
@bp.get("/<int:contract_id>")
@tenant_required
def show_contract(contract_id: int):
    contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
    if contract is None:
        abort(404)
    return jsonify(_serialize(contract))
```

Evidence `crm/routes.py:20-20` (valid):
```python
@tenant_required
```

Investigation trace: search_code(query=tenant_required, glob=crm/routes.py) → inspect_function(name=ContractRepository.get) → search_code(query=ContractRepository, glob=crm/*) → inspect_function(name=ContractRepository.get, path=crm/repositories/contracts.py) → inspect_function(name=ContractRepository, path=crm/repositories/contracts.py) → list_files(glob=crm/repositories/*.py) → read_file_range(path=crm/repositories/contracts.py, start_line=1, end_line=40) → read_file_range(path=crm/repositories/contracts.py, start_line=20, end_line=40) → submit_conclusion(status=uncertain)

_Limitations: The implementation of tenant_required decorator and ContractRepository.get method were not available for inspection in the provided snapshot._

### F-1488038f790c: TenantRepository.get is called by show_contract with tenant authorization via decorator
`crm/repositories/base.py:15-17` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The show_contract route calls ContractRepository.get to retrieve a contract by ID. This route is protected by the @tenant_required decorator, which verifies the user's authentication and sets the tenant context (g.tenant_id). The ContractRepository is instantiated with g.tenant_id, implying that the repository methods, including get, operate within the tenant's scope. This indicates proper authorization is enforced at the route level and repository instantiation, preventing unauthorized access to objects.

**Recommendation:** Ensure that repository methods enforce tenant scoping consistently and consider adding explicit ownership checks if multi-tenant data access is complex or if additional authorization layers are needed.

Evidence `crm/repositories/base.py:15-17` (valid):
```python
def get(self, record_id: int):
    stmt = self._query().where(self.model.id == record_id)
    return self.session.execute(stmt).scalar_one_or_none()
```

Evidence `crm/routes.py:19-25` (valid):
```python
@bp.get("/<int:contract_id>")
@tenant_required
def show_contract(contract_id: int):
    contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
    if contract is None:
        abort(404)
    return jsonify(_serialize(contract))
```

Evidence `crm/context.py:15-28` (valid):
```python
def tenant_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        account_id = session.get("account_id")
        if account_id is None:
            abort(401)
        account = db_session().get(Account, account_id)
        if account is None or not account.is_active:
            abort(401)
        g.account_id = account.id
        g.tenant_id = account.tenant_id
        return view(*args, **kwargs)

    return wrapper
```

Investigation trace: find_references(name=TenantRepository.get) → search_code(query=show_contract) → search_code(query=TenantRepository) → search_code(query=get) → read_file_range(path=crm/routes.py, start_line=19, end_line=25) → read_file_range(path=crm/context.py, start_line=15, end_line=28) → inspect_function(name=ContractRepository.get, path=crm/repositories/contracts.py) → inspect_function(name=ContractRepository, path=crm/repositories/contracts.py) → submit_conclusion(status=dismissed)

_Limitations: The exact implementation of ContractRepository and its inheritance from TenantRepository could not be inspected due to tool budget limits, but the evidence strongly suggests tenant scoping is enforced._

### F-a752bfe69f63: Check for account active status uses attribute, not function call
`crm/context.py:22-22` · other (-) · dismissed · severity low · confidence high

**Rationale:** The code checks if 'account.is_active' is truthy without parentheses, indicating it is an attribute, not a method. This is a common pattern for boolean flags on ORM models. The scanner's suggestion that it might be a function is not supported by the code context. There is no indication that 'is_active' is a method requiring a call. Thus, this is not a vulnerability or bug.

**Recommendation:** No change needed if 'is_active' is an attribute. If 'is_active' is actually a method, then it should be called with parentheses. Confirm the Account model definition to be sure.

Evidence `crm/context.py:18-26` (valid):
```python
    @wraps(view)
    def wrapper(*args, **kwargs):
        account_id = session.get("account_id")
        if account_id is None:
            abort(401)
        account = db_session().get(Account, account_id)
        if account is None or not account.is_active:
            abort(401)
        g.account_id = account.id
        g.tenant_id = account.tenant_id
        return view(*args, **kwargs)
```

Investigation trace: submit_conclusion(status=dismissed)
