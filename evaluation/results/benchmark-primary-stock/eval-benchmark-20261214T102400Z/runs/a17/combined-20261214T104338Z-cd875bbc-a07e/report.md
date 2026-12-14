# Security review: C · Combined agent

- Run ID: `combined-20261214T104338Z-cd875bbc-a07e`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a17` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `cd875bbc5bc36e08` content hash `0c8e3a82b61b9df2…`, 5 Python files, 0 skipped
- Started 2026-12-14T10:43:17+00:00, elapsed 21.7s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 12, tool calls 13, tokens 24411, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.3s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 22.3s
- Coverage: 5/5 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `projects/queries.py:10` | No issue: user.is_admin is a Boolean attribute, not a function | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `projects/services.py:10` | Authorization check present in archive_project via manageable_projects filtering | agent_discovery | valid |

### F-62911572b36f: Authorization check present in archive_project via manageable_projects filtering
`projects/services.py:10-16` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The archive_project function uses manageable_projects(current_user) to filter projects by those the current user is authorized to manage. manageable_projects checks if the user is admin or has a managing role on the project. The route calling archive_project is protected by @login_required, ensuring the user is authenticated. Therefore, authorization is enforced before the project is archived.

**Recommendation:** No change needed. Ensure manageable_projects remains correctly implemented and tested to enforce authorization.

Evidence `projects/services.py:10-16` (valid):
```python
def archive_project(project_id: int) -> Project:
    project = manageable_projects(current_user).filter(Project.id == project_id).first()
    if project is None:
        abort(404)
    project.archived_at = datetime.now(timezone.utc)
    db.session.commit()
    return project
```

Evidence `projects/queries.py:10-17` (valid):
```python
def manageable_projects(user):
    query = active_projects()
    if user.is_admin:
        return query
    return query.join(ProjectMember, ProjectMember.project_id == Project.id).filter(
        ProjectMember.user_id == user.id,
        ProjectMember.role.in_(MANAGING_ROLES),
    )
```

Evidence `projects/routes.py:9-13` (valid):
```python
@bp.post("/projects/<int:project_id>/archive")
@login_required
def archive(project_id: int):
    project = services.archive_project(project_id)
    return jsonify(id=project.id, archived_at=project.archived_at.isoformat())
```

Investigation trace: search_code(query=archive_project, glob=projects/routes.py) → search_code(query=manageable_projects) → search_code(query=current_user) → read_file_range(path=projects/queries.py, start_line=1, end_line=20) → read_file_range(path=projects/routes.py, start_line=5, end_line=20) → read_file_range(path=projects/services.py, start_line=1, end_line=20)

### F-2742ca49554c: No issue: user.is_admin is a Boolean attribute, not a function
`projects/queries.py:10-17` · other (-) · dismissed · severity low · confidence high

**Rationale:** The scanner suspected user.is_admin might be a function and should be called with parentheses. However, is_admin is a Boolean attribute defined in the User model, so the check without parentheses is correct. This is not a security or maintainability issue.

**Recommendation:** No change needed; the code is correct as is.

Evidence `projects/queries.py:10-17` (valid):
```python
def manageable_projects(user):
    query = active_projects()
    if user.is_admin:
        return query
    return query.join(ProjectMember, ProjectMember.project_id == Project.id).filter(
        ProjectMember.user_id == user.id,
        ProjectMember.role.in_(MANAGING_ROLES),
    )
```

Evidence `projects/models.py:6-12` (valid):
```python
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
```

Investigation trace: search_code(query=is_admin) → inspect_function(name=active_projects, path=projects/queries.py) → inspect_imports(path=projects/queries.py) → read_file_range(path=projects/models.py, start_line=1, end_line=20) → read_file_range(path=projects/models.py, start_line=21, end_line=40) → search_code(query=MANAGING_ROLES) → submit_conclusion(status=dismissed)
