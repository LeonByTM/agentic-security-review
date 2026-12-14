from flask import Blueprint, abort, request

from .pathcheck import is_under_root
from .storage import MEDIA_ROOT, send_media

bp = Blueprint("gallery", __name__)


@bp.get("/gallery/original")
def original():
    src = request.args.get("src", "")
    if not src or not is_under_root(MEDIA_ROOT, src):
        abort(403)
    return send_media(src)
