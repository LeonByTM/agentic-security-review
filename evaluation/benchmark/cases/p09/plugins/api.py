from flask import Blueprint, jsonify, request

from .installer import install_bundle

bp = Blueprint("plugins", __name__, url_prefix="/admin/plugins")


@bp.post("/upload")
def upload_plugin():
    bundle = request.files["bundle"]
    name = request.form["name"]
    installed = install_bundle(name, bundle.stream)
    return jsonify(installed=installed), 201
