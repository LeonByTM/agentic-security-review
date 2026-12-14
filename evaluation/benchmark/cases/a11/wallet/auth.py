from functools import wraps

import jwt
from flask import abort, g, request

from .config import SESSION_KEY


def customer_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        token = request.cookies.get("wallet_session")
        if not token:
            abort(401)
        try:
            claims = jwt.decode(token, SESSION_KEY, algorithms=["HS256"], audience="wallet")
        except jwt.PyJWTError:
            abort(401)
        g.customer_id = int(claims["sub"])
        return view(*args, **kwargs)

    return wrapper
