from functools import wraps

from flask import abort, current_app, g, session
from sqlalchemy.orm import Session

from .models import Account


def db_session() -> Session:
    if "db" not in g:
        g.db = Session(bind=current_app.extensions["engine"])
    return g.db


def tenant_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        account_id = session.get("account_id")
        if account_id is None:
            abort(401)
        account = db_session().get(Account, account_id)
        if account is None or not account.is_active:
            abort(401)
        g.account_id = account.id
        g.tenant_id = account.tenant_id
        return view(*args, **kwargs)

    return wrapper
