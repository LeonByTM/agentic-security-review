from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Team(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    manager_id = db.Column(db.Integer, db.ForeignKey("employee.id"))


class Employee(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="staff")
    team_id = db.Column(db.Integer, db.ForeignKey("team.id"))


class Timesheet(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("employee.id"), nullable=False)
    week_start = db.Column(db.Date, nullable=False)
    hours = db.Column(db.Numeric(5, 2), nullable=False)
    status = db.Column(db.String(12), nullable=False, default="draft")
    approved_by_id = db.Column(db.Integer, db.ForeignKey("employee.id"))
    approved_at = db.Column(db.DateTime(timezone=True))

    employee = db.relationship(Employee, foreign_keys=[employee_id])
