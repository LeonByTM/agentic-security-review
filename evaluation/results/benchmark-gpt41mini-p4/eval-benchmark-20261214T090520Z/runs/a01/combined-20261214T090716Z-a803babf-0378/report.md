# Security review: C · Combined agent

- Run ID: `combined-20261214T090716Z-a803babf-0378`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T09:06:44+00:00, elapsed 31.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 13, tool calls 19, tokens 26702, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.7s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 36.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.9s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 2, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `crm/context.py:22` | False positive: attribute access vs function call for account.is_active | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| uncertain | missing_object_authorization | high | `crm/repositories/base.py:15` | Uncertain if TenantRepository.get enforces ownership authorization for resource access | agent_discovery | valid |
| uncertain | missing_object_authorization | high | `crm/routes.py:19` | Uncertain if object-level authorization is enforced in show_contract route | agent_discovery | valid |

### F-905c164cf281: Uncertain if object-level authorization is enforced in show_contract route
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** The show_contract route is protected by the tenant_required decorator, which enforces authentication and sets g.tenant_id. The contract is fetched using ContractRepository.get with g.tenant_id, suggesting tenant scoping. However, the implementation of ContractRepository.get and its parent classes is not available, so it is unclear if the method enforces object-level authorization (ownership or permission checks) beyond tenant scoping. Without inspecting ContractRepository.get or its base classes, we cannot confirm if the user is authorized to access the specific contract.

**Recommendation:** Review the implementation of ContractRepository.get and its base classes to ensure that object-level authorization checks are performed to prevent unauthorized access to contracts.

Evidence `crm/routes.py:19-25` (valid):
```python
@bp.get("/<int:contract_id>")
@tenant_required
def show_contract(contract_id: int):
    contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
    if contract is None:
        abort(404)
    return jsonify(_serialize(contract)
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

Investigation trace: inspect_function(name=ContractRepository.get) → search_code(query=tenant_required, glob=crm/routes.py) → find_symbol(name=tenant_required) → read_file_range(path=crm/context.py, start_line=15, end_line=35) → search_code(query=ContractRepository, glob=crm/*.py) → inspect_function(name=ContractRepository.get, path=crm/repositories/contracts.py) → inspect_function(name=ContractRepository, path=crm/repositories/contracts.py) → find_symbol(name=TenantRepository) → submit_conclusion(status=uncertain)

_Limitations: The investigation could not inspect ContractRepository.get or its base classes, which may contain the authorization logic._

### F-1488038f790c: Uncertain if TenantRepository.get enforces ownership authorization for resource access
`crm/repositories/base.py:15-17` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** TenantRepository.get fetches a resource by ID without any visible ownership or permission checks. The show_contract route calls ContractRepository.get (not TenantRepository.get) after tenant_required, which enforces authentication and sets tenant context but does not verify ownership of the requested contract resource. The authorization check for ownership is not evident in the inspected code. Without inspecting ContractRepository.get or other deeper layers, it is uncertain if ownership is enforced.

**Recommendation:** Ensure that resource ownership or permission checks are performed when fetching resources by ID, either in the repository get method or in the route handler before returning the resource.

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

Investigation trace: search_code(query=show_contract, glob=crm/routes.py) → find_references(name=TenantRepository.get) → search_code(query=ownership) → search_code(query=authorize) → search_code(query=permission) → read_file_range(path=crm/routes.py, start_line=15, end_line=30) → read_file_range(path=crm/context.py, start_line=10, end_line=30) → inspect_function(name=ContractRepository.get, path=crm/routes.py) → submit_conclusion(status=uncertain)

_Limitations: Could not inspect ContractRepository.get implementation, which might contain ownership checks._

### F-a752bfe69f63: False positive: attribute access vs function call for account.is_active
`crm/context.py:22-22` · other (-) · dismissed · severity low · confidence high

**Rationale:** The code checks if account.is_active as an attribute, not as a function call. This is a common pattern for boolean flags on ORM models. The scanner warning about missing parentheses is a false positive here because is_active is likely an attribute, not a method. The authorization check is present and correctly aborts if the account is inactive or missing.

**Recommendation:** No change needed; ensure that is_active is indeed an attribute on the Account model.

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
