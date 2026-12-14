from functools import wraps

from flask import abort, g, session

from .services import repo


def owns_document(view):
    @wraps(view)
    def inner(doc_id: int, *args, **kwargs):
        if "user_id" not in session:
            abort(401)
        g.user_id = session["user_id"]
        if repo.find_for_owner(doc_id, g.user_id) is None:
            abort(404)
        return view(doc_id, *args, **kwargs)

    return inner
