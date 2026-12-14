from flask import Blueprint, jsonify

from .security import authenticated
from .services import load_document

bp = Blueprint("docs", __name__)


@bp.route("/documents/<int:doc_id>")
@authenticated
def show_document(doc_id: int):
    document = load_document(doc_id)
    return jsonify(document)
