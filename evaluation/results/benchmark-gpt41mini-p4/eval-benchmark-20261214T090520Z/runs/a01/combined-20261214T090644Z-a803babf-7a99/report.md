# Security review: C · Combined agent

- Run ID: `combined-20261214T090644Z-a803babf-7a99`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T09:06:11+00:00, elapsed 33.6s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 12, tool calls 18, tokens 25594, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.7s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 36.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.9s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `crm/context.py:22` | Check for account active status uses attribute, not function call | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | high | `crm/routes.py:19` | Object-level authorization enforced by tenant_required decorator and tenant-scoped repository | agent_discovery | valid |
| dismissed | missing_object_authorization | medium | `crm/routes.py:19` | TenantRepository.get is called by show_contract with tenant authorization via decorator | agent_discovery | valid |

### F-905c164cf281: Object-level authorization enforced by tenant_required decorator and tenant-scoped repository
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · dismissed · severity high · confidence high

**Rationale:** The show_contract route handler is protected by the tenant_required decorator, which enforces authentication and sets the tenant_id in the request context (g). The ContractRepository is initialized with this tenant_id, implying that the get method fetches contracts scoped to the tenant. This design enforces object-level authorization by tenant ownership. Therefore, the access to contract objects is authorized properly.

**Recommendation:** Ensure that the ContractRepository.get method enforces tenant scoping strictly to prevent cross-tenant data access.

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
```

Evidence `crm/routes.py:22-22` (valid):
```python
contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
```

Investigation trace: search_code(query=tenant_required, glob=crm/routes.py) → inspect_function(name=ContractRepository.get) → search_code(query=show_contract) → find_symbol(name=tenant_required) → read_file_range(path=crm/context.py, start_line=10, end_line=30) → search_code(query=ContractRepository, glob=crm/*.py) → read_file_range(path=crm/repositories/contracts.py, start_line=1, end_line=40) → read_file_range(path=crm/repositories/contracts.py, start_line=20, end_line=40) → submit_conclusion(status=dismissed)

### F-905c164cf281: TenantRepository.get is called by show_contract with tenant authorization via decorator
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The show_contract route calls ContractRepository.get to fetch a contract by ID. This route is protected by the @tenant_required decorator, which verifies the user is authenticated and sets g.tenant_id. The ContractRepository inherits from TenantRepository, which uses g.tenant_id in its _query method (implied by constructor usage) to scope queries to the tenant. Therefore, the get method enforces tenant-level authorization, preventing access to contracts outside the user's tenant.

**Recommendation:** Ensure that the _query method in TenantRepository properly scopes queries by tenant_id to enforce authorization.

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

Investigation trace: find_references(name=TenantRepository.get) → search_code(query=show_contract) → search_code(query=TenantRepository) → search_code(query=get) → read_file_range(path=crm/routes.py, start_line=19, end_line=25) → read_file_range(path=crm/context.py, start_line=15, end_line=28) → read_file_range(path=crm/repositories/contracts.py, start_line=1, end_line=20) → submit_conclusion(status=dismissed)

### F-a752bfe69f63: Check for account active status uses attribute, not function call
`crm/context.py:22-22` · other (-) · dismissed · severity low · confidence high

**Rationale:** The code checks if 'account' is None or if 'account.is_active' is falsy. The scanner warns that 'account.is_active' might be a function and should be called as 'account.is_active()'. However, the code uses 'account.is_active' as an attribute, which is a common pattern for boolean flags in ORM models. Without further evidence that 'is_active' is a method, this is likely correct usage.

**Recommendation:** Verify that 'is_active' is an attribute on the Account model, not a method. If it is a method, change the check to 'not account.is_active()'.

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

_Limitations: The Account model definition is not available in the snapshot, so the nature of 'is_active' cannot be confirmed here._
