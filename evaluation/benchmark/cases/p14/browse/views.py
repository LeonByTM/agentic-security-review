from flask import Blueprint, jsonify

from .guards import confined_path
from .listing import describe_directory

bp = Blueprint("browse", __name__)


@bp.get("/share/list")
@confined_path("folder")
def list_directory(folder):
    return jsonify(entries=describe_directory(str(folder)))
