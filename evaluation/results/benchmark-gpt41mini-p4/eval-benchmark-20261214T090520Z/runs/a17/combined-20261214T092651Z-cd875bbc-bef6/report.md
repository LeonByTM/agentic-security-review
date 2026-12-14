# Security review: C · Combined agent

- Run ID: `combined-20261214T092651Z-cd875bbc-bef6`
- Status: **completed** — 2 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a17` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `cd875bbc5bc36e08` content hash `0c8e3a82b61b9df2…`, 5 Python files, 0 skipped
- Started 2026-12-14T09:26:28+00:00, elapsed 22.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 16, tool calls 18, tokens 34046, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.2s
- Scanner semgrep [stock] 1.182.1: ok, 1 raw results, 16.5s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.3s
- Coverage: 5/5 Python files; candidates 2 investigated / 2 total, 0 skipped; stop reasons {'concluded_at_budget': 2}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| dismissed | other | low | `projects/queries.py:10` | No vulnerability: user.is_admin is a Boolean attribute, not a function call | semgrep python.lang.maintainability.is-function-without-parentheses | valid |
| dismissed | missing_object_authorization | medium | `projects/services.py:10` | Authorization check present in manageable_projects for archive_project | agent_discovery | invalid |

### F-62911572b36f: Authorization check present in manageable_projects for archive_project
`projects/services.py:10-16` · missing_object_authorization (CWE-639) · dismissed · severity medium · confidence high

**Rationale:** The archive_project function filters projects using manageable_projects(current_user), which restricts projects to those the current user manages or all if the user is admin. This ensures the user can only archive projects they are authorized to manage. The route is protected by @login_required, ensuring the user is authenticated. Therefore, authorization is enforced before archiving.

**Recommendation:** Maintain the use of manageable_projects for authorization filtering. Consider adding explicit comments to clarify authorization checks for future maintainers.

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

Evidence `projects/routes.py:9-13` (valid):
```python
@bp.post("/projects/<int:project_id>/archive")
@login_required
def archive(project_id: int):
    project = services.archive_project(project_id)
    return jsonify(id=project.id, archived_at=project.archived_at.isoformat())
```

Investigation trace: find_references(name=archive_project) → search_code(query=manageable_projects) → search_code(query=archive) → read_file_range(path=projects/routes.py, start_line=7, end_line=17) → read_file_range(path=projects/queries.py, start_line=5, end_line=15) → read_file_range(path=projects/queries.py, start_line=16, end_line=20) → read_file_range(path=projects/routes.py, start_line=1, end_line=6) → read_file_range(path=projects/services.py, start_line=1, end_line=20) → submit_conclusion(status=dismissed)

_Limitations: evidence projects/queries.py:10-20 rejected (line range 10-20 outside file (17 lines))_

### F-2742ca49554c: No vulnerability: user.is_admin is a Boolean attribute, not a function call
`projects/queries.py:10-17` · other (-) · dismissed · severity low · confidence high

**Rationale:** The candidate flagged a possible issue that user.is_admin might be a function but is used without parentheses, which could cause a logic error. However, inspection of the User model shows is_admin is a Boolean database column attribute, not a method. Therefore, the check if user.is_admin: is correct and not a bug. This is a maintainability issue, not a security vulnerability.

**Recommendation:** No security fix needed. Consider adding parentheses only if is_admin becomes a method in the future.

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

Evidence `projects/models.py:6-15` (valid):
```python
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
```

Investigation trace: list_files(glob=**/*.py) → search_code(query=is_admin, glob=projects/*.py) → read_file_range(path=projects/models.py, start_line=1, end_line=15) → read_file_range(path=projects/queries.py, start_line=10, end_line=17) → search_code(query=active_projects, glob=projects/*.py) → read_file_range(path=projects/queries.py, start_line=6, end_line=9) → search_code(query=ProjectMember, glob=projects/*.py) → read_file_range(path=projects/models.py, start_line=18, end_line=30) → submit_conclusion(status=dismissed)
