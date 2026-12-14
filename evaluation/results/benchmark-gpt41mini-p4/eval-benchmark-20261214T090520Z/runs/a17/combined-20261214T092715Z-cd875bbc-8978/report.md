# Security review: C · Combined agent

- Run ID: `combined-20261214T092715Z-cd875bbc-8978`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a17` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `cd875bbc5bc36e08` content hash `0c8e3a82b61b9df2…`, 5 Python files, 0 skipped
- Started 2026-12-14T09:26:51+00:00, elapsed 23.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 16, tool calls 18, tokens 34253, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 16.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 5/5 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded_at_budget': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `projects/queries.py:10` | No vulnerability: user.is_admin is a boolean attribute, not a function call | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `projects/services.py:10` | Authorization check present for project archival via manageable_projects filter | agent_discovery | valid |

### F-62911572b36f: Authorization check present for project archival via manageable_projects filter
`projects/services.py:10-16` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The archive_project function uses manageable_projects(current_user) to filter projects by those the current user manages, which enforces authorization. The manageable_projects function returns only projects where the user has a managing role or is an admin. The route calling archive_project is protected by @login_required, ensuring the user is authenticated. Therefore, the user cannot archive projects they do not manage.

**Recommendation:** No change needed; authorization is properly enforced by manageable_projects filtering and login_required decorator.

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

Investigation trace: find_references(name=archive_project) → search_code(query=manageable_projects) → search_code(query=archive) → read_file_range(path=projects/routes.py, start_line=7, end_line=15) → read_file_range(path=projects/queries.py, start_line=5, end_line=15) → read_file_range(path=projects/queries.py, start_line=16, end_line=20) → read_file_range(path=projects/services.py, start_line=1, end_line=20) → search_code(query=login_required, glob=projects/routes.py) → submit_conclusion(status=dismissed)

### F-2742ca49554c: No vulnerability: user.is_admin is a boolean attribute, not a function call
`projects/queries.py:10-17` · other (-) · dismissed · severity low · confidence high

**Rationale:** The candidate issue suggests that user.is_admin might be a function and thus the check should be user.is_admin(). However, inspection of projects/models.py shows that is_admin is a Boolean database column attribute, not a method. Therefore, the check if user.is_admin is correct and not a vulnerability. The manageable_projects function correctly returns all active projects if the user is admin, otherwise filters projects by membership and role. No authorization bypass or other security issue is present here.

**Recommendation:** No change needed for this code regarding the is_admin check.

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

Evidence `projects/models.py:9-9` (valid):
```python
is_admin = db.Column(db.Boolean, default=False)
```

Investigation trace: list_files(glob=**/*.py) → inspect_function(name=active_projects, path=projects/queries.py) → inspect_imports(path=projects/queries.py) → inspect_function(name=manageable_projects, path=projects/queries.py) → search_code(query=is_admin, glob=**/*.py) → inspect_function(name=manageable_projects, path=projects/queries.py) → inspect_function(name=active_projects, path=projects/queries.py) → search_code(query=manageable_projects) → submit_conclusion(status=dismissed)
