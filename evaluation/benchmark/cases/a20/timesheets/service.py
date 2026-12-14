from datetime import datetime, timezone

from .models import Employee, Team, Timesheet, db


class TimesheetError(Exception):
    pass


def pending_for_manager(manager: Employee) -> list[Timesheet]:
    return (
        Timesheet.query.join(Employee, Timesheet.employee_id == Employee.id)
        .join(Team, Employee.team_id == Team.id)
        .filter(Team.manager_id == manager.id, Timesheet.status == "submitted")
        .order_by(Timesheet.week_start)
        .all()
    )


def _week_label(sheet: Timesheet) -> str:
    return sheet.week_start.strftime("%G-W%V")


def approve(timesheet_id: int, approver: Employee) -> Timesheet:
    sheet = db.session.get(Timesheet, timesheet_id)
    if sheet is None:
        raise LookupError(timesheet_id)
    if sheet.status != "submitted":
        raise TimesheetError(f"{_week_label(sheet)} is {sheet.status}, not submitted")
    sheet.status = "approved"
    sheet.approved_by_id = approver.id
    sheet.approved_at = datetime.now(timezone.utc)
    db.session.commit()
    return sheet
