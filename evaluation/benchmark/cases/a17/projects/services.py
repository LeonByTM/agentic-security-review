from datetime import datetime, timezone

from flask import abort
from flask_login import current_user

from .models import Project, db
from .queries import manageable_projects


def archive_project(project_id: int) -> Project:
    project = manageable_projects(current_user).filter(Project.id == project_id).first()
    if project is None:
        abort(404)
    project.archived_at = datetime.now(timezone.utc)
    db.session.commit()
    return project
