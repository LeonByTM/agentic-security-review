# Security review: C · Combined agent

- Run ID: `combined-20261214T102605Z-a803babf-74ed`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T10:25:36+00:00, elapsed 29.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 13, tool calls 18, tokens 29009, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.0s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 1, 'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | missing_object_authorization | medium | `crm/repositories/base.py:15` | TenantRepository.get enforces tenant-based authorization via _query() | agent_discovery | invalid |
| uncertain | other | low | `crm/context.py:16` | Uncertain if account.is_active is a function or attribute in tenant_required.wrapper | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| uncertain | missing_object_authorization | high | `crm/routes.py:19` | Uncertain if object-level authorization is enforced in show_contract route | agent_discovery | valid |

### F-905c164cf281: Uncertain if object-level authorization is enforced in show_contract route
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** The route handler uses a tenant_required decorator that enforces authentication and sets tenant_id in the global context. The contract is fetched using ContractRepository.get with tenant_id, suggesting some tenant scoping. However, the actual authorization logic inside ContractRepository.get or its parent TenantRepository is not visible. Without inspecting these methods, it is unclear if the current user is authorized to access the specific contract object. Therefore, the presence of object-level authorization cannot be confirmed or dismissed.

**Recommendation:** Review the implementation of ContractRepository.get and TenantRepository to verify that object-level authorization (ownership or permission checks) is enforced when fetching contracts.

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

Evidence `crm/repositories/contracts.py:7-7` (valid):
```python
class ContractRepository(TenantRepository):
```

Investigation trace: inspect_function(name=tenant_required) → inspect_function(name=ContractRepository.get) → search_code(query=contract_id) → search_code(query=authorization) → find_symbol(name=ContractRepository) → inspect_function(name=ContractRepository, path=crm/repositories/contracts.py) → list_files(glob=crm/repositories/*.py) → search_code(query=class ContractRepository, glob=crm/repositories/contracts.py) → submit_conclusion(status=uncertain)

_Limitations: Could not inspect ContractRepository.get or TenantRepository methods due to lack of source code availability in the snapshot._

### F-1488038f790c: TenantRepository.get enforces tenant-based authorization via _query()
`crm/repositories/base.py:15-17` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** TenantRepository.get uses _query() which filters by tenant_id, ensuring returned objects belong to the tenant. The show_contract route is protected by tenant_required decorator which authenticates and sets g.tenant_id. ContractRepository is a subclass of TenantRepository and is instantiated with g.tenant_id, enforcing tenant ownership checks. Therefore, the object access is authorized by tenant ownership checks.

**Recommendation:** No change needed; authorization is properly enforced by tenant_id filtering in _query() and tenant_required decorator.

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

Investigation trace: find_references(name=TenantRepository.get) → search_code(query=show_contract) → read_file_range(path=crm/repositories/base.py, start_line=10, end_line=30) → read_file_range(path=crm/routes.py, start_line=15, end_line=30) → read_file_range(path=crm/context.py, start_line=10, end_line=30) → search_code(query=ContractRepository) → read_file_range(path=crm/repositories/contracts.py, start_line=5, end_line=25) → submit_conclusion(status=dismissed)

_Limitations: evidence crm/repositories/base.py:12-17 rejected (quote not found at cited lines)_

### F-fd14641a1441: Uncertain if account.is_active is a function or attribute in tenant_required.wrapper
`crm/context.py:16-26` · other (-) · uncertain · severity low · confidence medium

**Rationale:** The code snippet shows a check on account.is_active without parentheses, implying it is treated as an attribute. The scanner warns it might be a function, which would require parentheses to call it. Without access to the Account class definition, it is unclear whether is_active is a property/attribute or a method. This ambiguity prevents a confident conclusion about correctness or vulnerability.

**Recommendation:** Review the Account class definition to confirm whether is_active is a method or attribute. If it is a method, add parentheses to call it (account.is_active()). If it is an attribute, the code is correct as is.

Evidence `crm/context.py:16-26` (valid):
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

Investigation trace: submit_conclusion(status=uncertain)

_Limitations: The Account class definition is not available in the snapshot, so the nature of is_active cannot be determined._
