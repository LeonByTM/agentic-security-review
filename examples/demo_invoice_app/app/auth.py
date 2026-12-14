from dataclasses import dataclass
from functools import wraps

from flask import abort, g, session

from . import db


@dataclass
class User:
    id: int
    name: str
    is_admin: bool = False


def current_user() -> User:
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    row = db.get_user(user_id)
    return User(id=row["id"], name=row["name"], is_admin=row.get("is_admin", False))


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.user = current_user()
        return view(*args, **kwargs)

    return wrapper


def require_invoice_owner(user: User, invoice: dict) -> None:
    if invoice is None:
        abort(404)
    if invoice["owner_id"] != user.id and not user.is_admin:
        abort(403)
