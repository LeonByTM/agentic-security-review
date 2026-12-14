from .models import Project, ProjectMember

MANAGING_ROLES = ("owner", "maintainer")


def active_projects():
    return Project.query.filter(Project.archived_at.is_(None))


def manageable_projects(user):
    query = active_projects()
    if user.is_admin:
        return query
    return query.join(ProjectMember, ProjectMember.project_id == Project.id).filter(
        ProjectMember.user_id == user.id,
        ProjectMember.role.in_(MANAGING_ROLES),
    )
