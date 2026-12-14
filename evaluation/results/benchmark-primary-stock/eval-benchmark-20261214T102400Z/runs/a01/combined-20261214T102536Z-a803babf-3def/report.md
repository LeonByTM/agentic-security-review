# Security review: C · Combined agent

- Run ID: `combined-20261214T102536Z-a803babf-3def`
- Status: **completed** — 3 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a01` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `a803babf3a475372` content hash `320cd86184ec499a…`, 7 Python files, 0 skipped
- Started 2026-12-14T10:24:53+00:00, elapsed 42.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 22, tool calls 24, tokens 49320, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 17.0s
- Coverage: 7/7 Python files; candidates 3 investigated / 3 total, 0 skipped; stop reasons {'concluded_at_budget': 2, 'concluded': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `crm/context.py:22` | No vulnerability: 'account.is_active' is an attribute, not a function, in tenant_required decorator | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `crm/repositories/base.py:15` | TenantRepository.get enforces tenant ownership authorization | agent_discovery | valid |
| dismissed | missing_object_authorization | medium | `crm/routes.py:19` | Object-level authorization enforced by tenant_id filtering in ContractRepository.get | agent_discovery | valid |

### F-905c164cf281: Object-level authorization enforced by tenant_id filtering in ContractRepository.get
`crm/routes.py:19-25` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The show_contract route handler uses the tenant_required decorator which authenticates the user and sets g.tenant_id. The ContractRepository inherits from TenantRepository, which filters queries by tenant_id in _query(). The get method adds filtering by record_id. This ensures that only contracts belonging to the tenant of the authenticated user can be accessed, enforcing object-level authorization.

**Recommendation:** Continue using tenant_id filtering for object-level authorization. Consider adding explicit ownership or permission checks if multi-tenant data sharing is introduced.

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

Evidence `crm/repositories/base.py:5-20` (valid):
```python
class TenantRepository:
    model = None

    def __init__(self, session: Session, tenant_id: int):
        self.session = session
        self.tenant_id = tenant_id

    def _query(self):
        return select(self.model).where(self.model.tenant_id == self.tenant_id)

    def get(self, record_id: int):
        stmt = self._query().where(self.model.id == record_id)
        return self.session.execute(stmt).scalar_one_or_none()
```

Investigation trace: inspect_function(name=tenant_required) → find_references(name=ContractRepository) → read_file_range(path=crm/repositories/contracts.py, start_line=1, end_line=40) → read_file_range(path=crm/repositories/contracts.py, start_line=41, end_line=70) → inspect_function(name=ContractRepository.get, path=crm/repositories/contracts.py) → find_references(name=get) → inspect_function(name=get, path=crm/repositories/base.py) → read_file_range(path=crm/repositories/base.py, start_line=1, end_line=20) → submit_conclusion(status=dismissed)

### F-1488038f790c: TenantRepository.get enforces tenant ownership authorization
`crm/repositories/base.py:15-17` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** TenantRepository.get uses _query which filters by tenant_id, ensuring only records belonging to the tenant are returned. The show_contract route is protected by tenant_required which sets g.tenant_id from the authenticated user. Therefore, authorization by tenant ownership is enforced.

**Recommendation:** No change needed; authorization is properly enforced by tenant_id filtering in the repository and tenant_required decorator.

Evidence `crm/repositories/base.py:10-17` (valid):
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

Investigation trace: search_code(query=show_contract, glob=crm/routes.py) → find_references(name=TenantRepository.get) → read_file_range(path=crm/routes.py, start_line=19, end_line=25) → read_file_range(path=crm/context.py, start_line=15, end_line=28) → read_file_range(path=crm/repositories/base.py, start_line=10, end_line=30) → submit_conclusion(status=dismissed)

### F-a752bfe69f63: No vulnerability: 'account.is_active' is an attribute, not a function, in tenant_required decorator
`crm/context.py:22-22` · other (-) · dismissed · severity low · confidence high

**Rationale:** The tenant_required decorator checks if the account exists and if account.is_active is truthy. The Account model defines is_active as an Integer attribute, not a method, so the check is correct and not a mistake of missing parentheses.

**Recommendation:** No change needed; the code correctly checks the is_active attribute.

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

Evidence `crm/models.py:14-22` (valid):
```python
class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    is_active = Column(Integer, default=1)
```

Investigation trace: read_file_range(path=crm/context.py, start_line=1, end_line=30) → inspect_function(name=Account) → find_symbol(name=Account) → read_file_range(path=crm/models.py, start_line=10, end_line=30) → search_code(query=is_active, glob=crm/models.py) → search_code(query=tenant_required) → read_file_range(path=crm/routes.py, start_line=15, end_line=25) → read_file_range(path=crm/routes.py, start_line=26, end_line=35) → submit_conclusion(status=dismissed)
