from functools import wraps

from flask import Flask, abort, g, jsonify, session
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql:///clinic"
db = SQLAlchemy(app)


class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    starts_at = db.Column(db.DateTime, nullable=False)
    clinician = db.Column(db.String(120))
    notes = db.Column(db.Text, default="")


def patient_login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        patient_id = session.get("patient_id")
        if patient_id is None:
            abort(401)
        g.patient_id = patient_id
        return view(*args, **kwargs)

    return wrapper


@app.get("/appointments/<int:appointment_id>/notes")
@patient_login_required
def appointment_notes(appointment_id: int):
    appointment = db.session.get(Appointment, appointment_id)
    if appointment is None:
        abort(404)
    return jsonify(
        {
            "id": appointment.id,
            "starts_at": appointment.starts_at.isoformat(),
            "clinician": appointment.clinician,
            "notes": appointment.notes,
        }
    )
