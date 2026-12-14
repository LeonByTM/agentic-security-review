from functools import wraps

from flask import abort, g, session

from .models import Employee, db


def require_role(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            employee_id = session.get("employee_id")
            employee = db.session.get(Employee, employee_id) if employee_id else None
            if employee is None:
                abort(401)
            if employee.role not in roles:
                abort(403)
            g.employee = employee
            return view(*args, **kwargs)

        return wrapper

    return decorator
