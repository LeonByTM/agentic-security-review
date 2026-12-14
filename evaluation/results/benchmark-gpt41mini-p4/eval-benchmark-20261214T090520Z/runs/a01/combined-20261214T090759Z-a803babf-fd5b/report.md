# Security review: C · Combined agent

- Run ID: `combined-20261214T090759Z-a803babf-fd5b`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T09:07:16+00:00, elapsed 43.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 24, tool calls 27, tokens 58020, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.7s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 36.1s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 3.9s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 3}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | medium | `crm/context.py:16` | No vulnerability: 'account.is_active' is an attribute, not a function, and authorization is enforced | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `crm/repositories/base.py:15` | TenantRepository.get enforces tenant-based authorization via query filtering | agent_discovery | valid |
| uncertain | missing_object_authorization | high | `crm/routes.py:19` | Uncertain if object-level authorization is enforced in show_contract route | agent_discovery | invalid |

### F-905c164cf281: Uncertain if object-level authorization is enforced in show_contract route
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** The show_contract route uses a tenant_required decorator that enforces authentication and sets g.tenant_id. The ContractRepository inherits from TenantRepository, which likely scopes queries to the tenant, but the get method shown only filters by record ID without explicit tenant filtering. It is unclear if _query() in TenantRepository applies tenant scoping. Without confirmation that the query filters by tenant or user ownership, it is uncertain if object-level authorization is enforced.

**Recommendation:** Verify that TenantRepository._query() or ContractRepository.get() enforces tenant or user ownership filtering to prevent unauthorized access to contracts across tenants.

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

Evidence `crm/repositories/base.py:15-17` (valid):
```python
def get(self, record_id: int):
    stmt = self._query().where(self.model.id == record_id)
    return self.session.execute(stmt).scalar_one_or_none()
```

Investigation trace: inspect_function(name=tenant_required) → inspect_function(name=ContractRepository.get) → find_symbol(name=ContractRepository) → inspect_function(name=ContractRepository, path=crm/repositories/contracts.py) → list_files(glob=crm/repositories/*.py) → read_file_range(path=crm/repositories/contracts.py, start_line=1, end_line=40) → read_file_range(path=crm/repositories/contracts.py, start_line=12, end_line=40) → inspect_function(name=TenantRepository.get, path=crm/repositories/base.py) → submit_conclusion(status=uncertain)

_Limitations: The implementation of TenantRepository._query() was not inspected and could contain the necessary authorization checks. | evidence crm/routes.py:19-25 rejected (quote not found at cited lines)_

### F-1488038f790c: TenantRepository.get enforces tenant-based authorization via query filtering
`crm/repositories/base.py:15-17` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The TenantRepository.get method uses a query filtered by tenant_id, which is set from the authenticated user's tenant context via the tenant_required decorator. The show_contract route applies this decorator and passes the tenant_id to the repository, ensuring that only objects belonging to the tenant can be accessed. This enforces proper authorization and prevents IDOR.

**Recommendation:** Continue using tenant scoping in repository queries and ensure all routes accessing tenant-scoped resources use the tenant_required decorator or equivalent authorization checks.

Evidence `crm/repositories/base.py:12-17` (valid):
```python
    def _query(self):
        return select(self.model).where(self.model.tenant_id == self.tenant_id)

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

Investigation trace: find_references(name=TenantRepository.get) → search_code(query=show_contract) → read_file_range(path=crm/repositories/base.py, start_line=1, end_line=30) → read_file_range(path=crm/routes.py, start_line=15, end_line=30) → read_file_range(path=crm/context.py, start_line=10, end_line=30) → read_file_range(path=crm/repositories/base.py, start_line=1, end_line=30) → read_file_range(path=crm/repositories/contract.py, start_line=1, end_line=20) → search_code(query=ContractRepository) → submit_conclusion(status=dismissed)

### F-fd14641a1441: No vulnerability: 'account.is_active' is an attribute, not a function, and authorization is enforced
`crm/context.py:16-26` · other (-) · dismissed · severity medium · confidence high

**Rationale:** The tenant_required decorator enforces authorization by checking that the session has an account_id, that the account exists, and that the account's is_active attribute is truthy. The is_active attribute is a database column (Integer), not a method, so the check is correct. The route handler show_contract uses this decorator, ensuring authorization before accessing tenant-specific data. Therefore, there is no missing authorization or misuse of is_active as a function.

**Recommendation:** No change needed. The code correctly enforces authorization and uses is_active as an attribute.

Evidence `crm/context.py:16-26` (valid):
```python
16:     @wraps(view)
17:     def wrapper(*args, **kwargs):
18:         account_id = session.get("account_id")
19:         if account_id is None:
20:             abort(401)
21:         account = db_session().get(Account, account_id)
22:         if account is None or not account.is_active:
23:             abort(401)
24:         g.account_id = account.id
25:         g.tenant_id = account.tenant_id
26:         return view(*args, **kwargs)
```

Evidence `crm/models.py:14-22` (valid):
```python
14: class Account(Base):
15:     __tablename__ = "accounts"
16: 
17:     id = Column(Integer, primary_key=True)
18:     tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False)
19:     email = Column(String(255), unique=True, nullable=False)
20:     is_active = Column(Integer, default=1)
```

Evidence `crm/routes.py:19-25` (valid):
```python
19: @bp.get("/<int:contract_id>")
20: @tenant_required
21: def show_contract(contract_id: int):
22:     contract = ContractRepository(db_session(), g.tenant_id).get(contract_id)
23:     if contract is None:
24:         abort(404)
25:     return jsonify(_serialize(contract))
```

Investigation trace: read_file_range(path=crm/context.py, start_line=1, end_line=30) → inspect_imports(path=crm/models.py) → read_file_range(path=crm/models.py, start_line=1, end_line=40) → inspect_function(name=tenant_required.wrapper, path=crm/context.py) → search_code(query=tenant_required, glob=**/*.py) → read_file_range(path=crm/routes.py, start_line=10, end_line=30) → inspect_function(name=show_contract, path=crm/routes.py) → inspect_function(name=ContractRepository.get) → submit_conclusion(status=dismissed)
