from flask import Blueprint, abort, g, jsonify

from . import service
from .auth import require_role

bp = Blueprint("timesheets", __name__, url_prefix="/timesheets")


@bp.post("/<int:timesheet_id>/approve")
@require_role("manager")
def approve_timesheet(timesheet_id: int):
    try:
        sheet = service.approve(timesheet_id, g.employee)
    except LookupError:
        abort(404)
    except service.TimesheetError as exc:
        return jsonify({"error": str(exc)}), 409
    return jsonify({"id": sheet.id, "status": sheet.status, "approved_at": sheet.approved_at.isoformat()})
