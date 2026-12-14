from flask import Blueprint, jsonify
from flask_login import login_required

from . import services

bp = Blueprint("projects", __name__)


@bp.post("/projects/<int:project_id>/archive")
@login_required
def archive(project_id: int):
    project = services.archive_project(project_id)
    return jsonify(id=project.id, archived_at=project.archived_at.isoformat())
